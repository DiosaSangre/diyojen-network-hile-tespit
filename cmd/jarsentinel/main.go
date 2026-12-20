package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/jarsentinel/jarsentinel/internal/analyzer"
	"github.com/jarsentinel/jarsentinel/internal/report"
	"github.com/jarsentinel/jarsentinel/internal/rules"
	"github.com/jarsentinel/jarsentinel/internal/scanner"
	"github.com/jarsentinel/jarsentinel/internal/web"
)

func main() {
	var (
		cliMode     = flag.Bool("cli", false, "Arayüz açmadan komut satırında 3 fazlı tam tarama çalıştır")
		scanJar     = flag.String("scan-jar", "", "Tek bir JAR dosyasını 5 katmanlı bytecode motoruyla analiz et")
		extractRule = flag.String("extract-rule", "", "Bir hile JAR'ından statik imza çıkarıp özel kural olarak kaydet")
		ruleName    = flag.String("rule-name", "", "--extract-rule için özel hile adı")
		extraDir    = flag.String("dir", "", "Taranacak ek klasör veya Minecraft profil dizini")
		fullDisk    = flag.Bool("full-disk", false, "Tüm disk sürücülerinde derin JAR araması yap")
		outHTML     = flag.String("html", "", "HTML rapor kaydetme yolu (örn. rapor.html)")
		outJSON     = flag.String("json", "", "JSON rapor kaydetme yolu (örn. rapor.json)")
		addr        = flag.String("addr", "127.0.0.1:0", "Masaüstü web sunucu adresi (varsayılan rastgele yerel port)")
		noBrowser   = flag.Bool("no-browser", false, "Başlangıçta masaüstü penceresini otomatik açma")
		dataDir     = flag.String("data-dir", "", "Özel kuralların ve politikanın saklanacağı dizin")
	)
	flag.Parse()

	store, err := rules.NewStore(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Kural veritabanı yüklenemedi: %v\n", err)
		os.Exit(1)
	}

	engine := scanner.NewEngine(store)

	// Mode 1: Extract custom rule from a cheat JAR (static, never executes!)
	if *extractRule != "" {
		raw, err := os.ReadFile(*extractRule)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Dosya okunamadı: %v\n", err)
			os.Exit(1)
		}
		sig, err := rules.ExtractRuleFromJAR(*extractRule, raw, *ruleName, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "İmza çıkarılamadı: %v\n", err)
			os.Exit(1)
		}
		if err := store.AddCustomRule(sig.SuggestedRule); err != nil {
			fmt.Fprintf(os.Stderr, "Kural kaydedilemedi: %v\n", err)
			os.Exit(1)
		}
		b, _ := json.MarshalIndent(sig, "", "  ")
		fmt.Println(string(b))
		fmt.Printf("\n✅ '%s' özel kuralı başarıyla kaydedildi!\n", sig.SuggestedRule.Name)
		return
	}

	// Mode 2: Single JAR 5-layer inspection
	if *scanJar != "" {
		db, pol := store.Snapshot()
		res := analyzer.AnalyzeJarFile(context.Background(), *scanJar, &db, pol, engine.Modrinth, false)
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		if res.Verdict == "cheat" {
			os.Exit(2)
		}
		return
	}

	// Mode 3: Full 3-Phase CLI Scan
	if *cliMode {
		opts := scanner.DefaultScanOptions()
		opts.FullDisk = *fullDisk
		if *extraDir != "" {
			opts.ExtraDirs = []string{*extraDir}
		}

		rep := engine.Run(context.Background(), opts, func(ev scanner.ProgressEvent) {
			fmt.Printf("[FAZ %d | %3d%%] %s\n", ev.Phase, ev.Percent, ev.Step)
		})

		printCLISummary(rep)

		if *outHTML != "" {
			if err := os.WriteFile(*outHTML, []byte(report.ToHTML(rep)), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "HTML rapor yazılamadı: %v\n", err)
			} else {
				fmt.Printf("📄 HTML rapor kaydedildi: %s\n", *outHTML)
			}
		}
		if *outJSON != "" {
			if b, err := report.ToJSON(rep); err == nil {
				if err := os.WriteFile(*outJSON, b, 0o644); err != nil {
					fmt.Fprintf(os.Stderr, "JSON rapor yazılamadı: %v\n", err)
				} else {
					fmt.Printf("{ } JSON rapor kaydedildi: %s\n", *outJSON)
				}
			}
		}
		if rep.OverallVerdict == "CHEAT_DETECTED" {
			os.Exit(2)
		}
		return
	}

	// Mode 4 (Default): Launch Modern Desktop App Window
	srv := web.NewServer(engine)
	if err := srv.Start(*addr, !*noBrowser); err != nil {
		fmt.Fprintf(os.Stderr, "Sunucu başlatılamadı: %v\n", err)
		os.Exit(1)
	}
}

func printCLISummary(rep *scanner.ScanReport) {
	fmt.Println("\n============================================================")
	fmt.Printf("  Diyojen Network Hile Tespit Sonucu: %s (Skor: %d/100)\n", rep.OverallVerdict, rep.OverallScore)
	fmt.Printf("  Süre: %d ms | Taranan JAR: %d | Kesin Hile: %d | Şüpheli: %d\n",
		rep.DurationMs, rep.Summary.TotalJarsScanned, rep.Summary.CheatsFound, rep.Summary.SuspiciousFound)
	fmt.Println("============================================================")

	for _, j := range rep.Phase1.Jars {
		if j.Verdict == "clean" || j.Verdict == "verified_clean" {
			continue
		}
		fmt.Printf("\n[%s | %d/100] %s\n  Yol: %s\n  Loader: %s | Mod ID: %s\n",
			strings.ToUpper(j.Verdict), j.RiskScore, j.FileName, j.Path, j.Loader, strings.Join(j.ModIDs, ", "))
		for _, ev := range j.Evidence {
			fmt.Printf("  - (%s) %s: %s\n", ev.Layer, ev.Title, ev.Detail)
		}
	}
	for _, rp := range rep.Phase1.ResourcePacks {
		fmt.Printf("\n[XRAY PACK | %d/100] %s — %s\n", rp.Score, rp.Name, rp.Reason)
	}
	for _, ct := range rep.Phase1.ConfigTraces {
		fmt.Printf("\n[CONFIG İZİ] %s — %s\n", ct.Path, ct.Reason)
	}
	for _, p := range rep.Phase2.Processes {
		for _, fl := range p.SuspiciousFlags {
			fmt.Printf("\n[JVM FLAG PID %d] %s — %s\n", p.PID, fl.Flag, fl.Reason)
		}
		for _, m := range p.SuspiciousModules {
			fmt.Printf("\n[DLL/MODÜL PID %d] %s — %s\n", p.PID, m.Path, m.Reason)
		}
	}
	for _, a := range rep.Phase3.Artifacts {
		fmt.Printf("\n[%s] %s — %s\n", a.Source, a.Name, a.Reason)
	}
	for _, b := range rep.Phase3.BrowserHits {
		fmt.Printf("\n[TARAYICI %s] %s — %s\n", b.Browser, b.Match, b.Reason)
	}
}
