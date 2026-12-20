package report

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/jarsentinel/jarsentinel/internal/scanner"
)

//go:embed logo.png
var logoPNG []byte

// ToJSON serializes a ScanReport as indented JSON.
func ToJSON(rep *scanner.ScanReport) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

// ToHTML renders a standalone, offline-viewable HTML evidence report.
func ToHTML(rep *scanner.ScanReport) string {
	var b strings.Builder
	badgeColor := "#22c55e"
	verdictTR := "TEMİZ"
	switch rep.OverallVerdict {
	case "CHEAT_DETECTED":
		badgeColor = "#ef4444"
		verdictTR = "HİLE TESPİT EDİLDİ"
	case "SUSPICIOUS":
		badgeColor = "#f97316"
		verdictTR = "ŞÜPHELİ BULGULAR"
	case "POLICY_WARNING":
		badgeColor = "#eab308"
		verdictTR = "SUNUCU POLİTİKASI UYARISI"
	}

	logoB64 := base64.StdEncoding.EncodeToString(logoPNG)

	b.WriteString(`<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><title>Diyojen Network Hile Tespit Raporu - ` + html.EscapeString(rep.ScanID) + `</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#050a15;color:#e6f0ff;margin:0;padding:28px}
.wrap{max-width:1100px;margin:0 auto}
.header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1d3156;padding-bottom:16px;margin-bottom:20px;gap:16px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:14px}
.brand img{width:54px;height:54px;border-radius:12px;border:2px solid #00e5ff;box-shadow:0 0 18px rgba(0,229,255,0.35)}
.badge{padding:8px 16px;border-radius:999px;font-weight:800;color:#fff;background:` + badgeColor + `}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}
.card{background:#0b1426;border:1px solid #1d3156;border-radius:12px;padding:16px}
.num{font-size:28px;font-weight:800}
h2{margin-top:28px;border-left:4px solid #00e5ff;padding-left:10px;font-size:18px}
table{width:100%;border-collapse:collapse;background:#0b1426;border-radius:10px;overflow:hidden;margin-top:10px}
th,td{padding:10px 12px;border-bottom:1px solid #1d3156;text-align:left;font-size:13px;vertical-align:top}
th{background:#12213d;color:#8ea7cc}
.tag{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700}
.cheat{background:#7f1d1d;color:#fecaca}.suspicious{background:#7c2d12;color:#fed7aa}.policy{background:#713f12;color:#fef08a}.clean{background:#14532d;color:#bbf7d0}
code{background:#12213d;padding:2px 5px;border-radius:4px;font-size:12px;word-break:break-all}
</style></head><body><div class="wrap">`)

	b.WriteString(fmt.Sprintf(`<div class="header"><div class="brand"><img src="data:image/png;base64,%s" alt="Diyojen Network"><div><h1 style="margin:0;font-size:22px">Diyojen Network Hile Tespit Raporu</h1>
<div style="color:#8ea7cc;font-size:13px;margin-top:4px">Rapor ID: %s | Bilgisayar: %s (%s) | Süre: %d ms | Tarih: %s</div></div></div>
<div class="badge">%s (%d/100)</div></div>`,
		logoB64,
		html.EscapeString(rep.ScanID),
		html.EscapeString(rep.Hostname),
		html.EscapeString(rep.HostOS),
		rep.DurationMs,
		rep.FinishedAt.Format("02.01.2006 15:04:05"),
		verdictTR,
		rep.OverallScore,
	))

	b.WriteString(fmt.Sprintf(`<div class="grid">
<div class="card"><div style="color:#94a3b8;font-size:12px">Kesin Hile</div><div class="num" style="color:#f87171">%d</div></div>
<div class="card"><div style="color:#94a3b8;font-size:12px">Şüpheli JAR</div><div class="num" style="color:#fb923c">%d</div></div>
<div class="card"><div style="color:#94a3b8;font-size:12px">Süreç / Sistem İzi</div><div class="num" style="color:#facc15">%d</div></div>
<div class="card"><div style="color:#94a3b8;font-size:12px">Toplam Taranan JAR</div><div class="num" style="color:#38bdf8">%d</div></div>
</div>`,
		rep.Summary.CheatsFound,
		rep.Summary.SuspiciousFound,
		rep.Summary.ProcessAlerts+rep.Summary.ArtifactAlerts+rep.Summary.BrowserAlerts,
		rep.Summary.TotalJarsScanned,
	))

	// Phase 1 JAR findings
	b.WriteString(`<h2>Faz 1 — JAR Yapısal Analiz Bulguları</h2><table><thead><tr><th>Durum</th><th>Skor</th><th>Dosya & Yol</th><th>Loader / Mod ID</th><th>Teknik Kanıtlar</th></tr></thead><tbody>`)
	for _, j := range rep.Phase1.Jars {
		if j.Verdict == "clean" || j.Verdict == "verified_clean" {
			continue
		}
		cls := j.Verdict
		var evLines []string
		for _, e := range j.Evidence {
			evLines = append(evLines, fmt.Sprintf("<strong>%s</strong>: %s", html.EscapeString(e.Title), html.EscapeString(e.Detail)))
		}
		b.WriteString(fmt.Sprintf(`<tr><td><span class="tag %s">%s</span></td><td><strong>%d</strong></td><td><strong>%s</strong><br><code>%s</code><br><span style="color:#64748b;font-size:11px">SHA256: %s</span></td><td>%s<br>%s</td><td>%s</td></tr>`,
			html.EscapeString(cls),
			strings.ToUpper(html.EscapeString(j.Verdict)),
			j.RiskScore,
			html.EscapeString(j.FileName),
			html.EscapeString(j.Path),
			html.EscapeString(j.SHA256),
			html.EscapeString(j.Loader),
			html.EscapeString(strings.Join(j.ModIDs, ", ")),
			strings.Join(evLines, "<br>"),
		))
	}
	b.WriteString(`</tbody></table>`)

	// XRay Resource packs & Config/USN/Timestamp
	if len(rep.Phase1.ResourcePacks)+len(rep.Phase1.ConfigTraces)+len(rep.Phase1.TimestampAnomalies)+len(rep.Phase1.USNEvents) > 0 {
		b.WriteString(`<h2>Faz 1 — XRay Paketleri, Config İzleri & USN Journal</h2><table><thead><tr><th>Tür</th><th>Detay</th><th>Yol / Dosya</th></tr></thead><tbody>`)
		for _, rp := range rep.Phase1.ResourcePacks {
			b.WriteString(fmt.Sprintf(`<tr><td><span class="tag cheat">XRAY PACK</span></td><td>%s</td><td><code>%s</code></td></tr>`, html.EscapeString(rp.Reason), html.EscapeString(rp.Path)))
		}
		for _, ct := range rep.Phase1.ConfigTraces {
			b.WriteString(fmt.Sprintf(`<tr><td><span class="tag suspicious">CONFIG İZİ</span></td><td>%s</td><td><code>%s</code></td></tr>`, html.EscapeString(ct.Reason), html.EscapeString(ct.Path)))
		}
		for _, ta := range rep.Phase1.TimestampAnomalies {
			b.WriteString(fmt.Sprintf(`<tr><td><span class="tag suspicious">ZAMAN ANOMALİSİ</span></td><td>%s</td><td><code>%s</code></td></tr>`, html.EscapeString(ta.Reason), html.EscapeString(ta.Path)))
		}
		for _, u := range rep.Phase1.USNEvents {
			b.WriteString(fmt.Sprintf(`<tr><td><span class="tag policy">USN %s</span></td><td>%s (%s)</td><td><code>%s\%s</code></td></tr>`, html.EscapeString(u.Action), html.EscapeString(u.Reason), u.Timestamp.Format("15:04:05"), html.EscapeString(u.Drive), html.EscapeString(u.FileName)))
		}
		b.WriteString(`</tbody></table>`)
	}

	// Phase 2
	if len(rep.Phase2.Processes)+len(rep.Phase2.LogFindings) > 0 {
		b.WriteString(`<h2>Faz 2 — Aktif Minecraft / JVM Süreçleri & Loglar</h2><table><thead><tr><th>Kaynak</th><th>Detay</th></tr></thead><tbody>`)
		for _, p := range rep.Phase2.Processes {
			for _, f := range p.SuspiciousFlags {
				b.WriteString(fmt.Sprintf(`<tr><td>PID %d (%s)</td><td><strong>%s</strong>: <code>%s</code></td></tr>`, p.PID, html.EscapeString(p.Name), html.EscapeString(f.Reason), html.EscapeString(f.Flag)))
			}
			for _, m := range p.SuspiciousModules {
				b.WriteString(fmt.Sprintf(`<tr><td>PID %d DLL/Modül</td><td><strong>%s</strong>: <code>%s</code></td></tr>`, p.PID, html.EscapeString(m.Reason), html.EscapeString(m.Path)))
			}
		}
		for _, lf := range rep.Phase2.LogFindings {
			b.WriteString(fmt.Sprintf(`<tr><td>latest.log (Satır %d)</td><td>%s<br><code>%s</code></td></tr>`, lf.LineNum, html.EscapeString(lf.Reason), html.EscapeString(lf.LineText)))
		}
		b.WriteString(`</tbody></table>`)
	}

	// Phase 3
	if len(rep.Phase3.Artifacts)+len(rep.Phase3.BrowserHits) > 0 {
		b.WriteString(`<h2>Faz 3 — Sistem İzleri & Tarayıcı İndirme Eşleşmeleri</h2><table><thead><tr><th>Kaynak</th><th>Detay</th><th>Yol / URL</th></tr></thead><tbody>`)
		for _, a := range rep.Phase3.Artifacts {
			b.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td><code>%s</code></td></tr>`, html.EscapeString(a.Source), html.EscapeString(a.Reason), html.EscapeString(a.Path)))
		}
		for _, br := range rep.Phase3.BrowserHits {
			b.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td><code>%s</code></td></tr>`, html.EscapeString(br.Browser), html.EscapeString(br.Reason), html.EscapeString(br.Match)))
		}
		b.WriteString(`</tbody></table>`)
	}

	b.WriteString(`</div></body></html>`)
	return b.String()
}

// SendDiscordWebhook posts a concise summary embed to a Discord Webhook URL.
func SendDiscordWebhook(webhookURL string, rep *scanner.ScanReport, playerName string) error {
	if !strings.HasPrefix(webhookURL, "https://discord.com/api/webhooks/") && !strings.HasPrefix(webhookURL, "https://discordapp.com/api/webhooks/") {
		return fmt.Errorf("geçersiz Discord Webhook URL'si")
	}

	color := 0x22c55e
	switch rep.OverallVerdict {
	case "CHEAT_DETECTED":
		color = 0xef4444
	case "SUSPICIOUS":
		color = 0xf97316
	case "POLICY_WARNING":
		color = 0xeab308
	}

	var topFindings []string
	for _, j := range rep.Phase1.Jars {
		if j.Verdict == "cheat" || j.Verdict == "suspicious" {
			topFindings = append(topFindings, fmt.Sprintf("• **%s** (`%d/100` — %s)", j.FileName, j.RiskScore, strings.Join(j.MatchedRules, ", ")))
		}
		if len(topFindings) >= 8 {
			break
		}
	}
	for _, rp := range rep.Phase1.ResourcePacks {
		topFindings = append(topFindings, fmt.Sprintf("• **XRay Pack:** `%s`", rp.Name))
	}
	if len(topFindings) == 0 {
		topFindings = append(topFindings, "Kritik veya şüpheli JAR bulgusu yok.")
	}

	title := fmt.Sprintf("Diyojen Network Hile Tespit Raporu — %s", rep.OverallVerdict)
	if playerName != "" {
		title = fmt.Sprintf("Diyojen Network Hile Tespit (%s) — %s", playerName, rep.OverallVerdict)
	}

	payload := map[string]any{
		"embeds": []map[string]any{
			{
				"title":       title,
				"description": strings.Join(topFindings, "\n"),
				"color":       color,
				"fields": []map[string]any{
					{"name": "Genel Skor", "value": fmt.Sprintf("%d/100", rep.OverallScore), "inline": true},
					{"name": "Kesin Hile", "value": fmt.Sprintf("%d", rep.Summary.CheatsFound), "inline": true},
					{"name": "Şüpheli JAR", "value": fmt.Sprintf("%d", rep.Summary.SuspiciousFound), "inline": true},
					{"name": "Taranan JAR", "value": fmt.Sprintf("%d", rep.Summary.TotalJarsScanned), "inline": true},
					{"name": "Süreç/Sistem İzi", "value": fmt.Sprintf("%d", rep.Summary.ProcessAlerts+rep.Summary.ArtifactAlerts), "inline": true},
					{"name": "Tarayıcı Eşleşmesi", "value": fmt.Sprintf("%d", rep.Summary.BrowserAlerts), "inline": true},
				},
				"footer": map[string]any{
					"text": fmt.Sprintf("Diyojen Network Hile Tespit v%s | %s | %d ms", rep.ToolVersion, rep.ScanID, rep.DurationMs),
				},
				"timestamp": rep.FinishedAt.UTC().Format(time.RFC3339),
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Discord HTTP %d döndürdü", resp.StatusCode)
	}
	return nil
}
