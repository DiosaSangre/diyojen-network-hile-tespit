package analyzer

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jarsentinel/jarsentinel/internal/bytecode"
	"github.com/jarsentinel/jarsentinel/internal/rules"
)

// EvidenceItem represents a single verifiable technical proof discovered during analysis.
type EvidenceItem struct {
	Layer       string `json:"layer"`    // "hash" | "manifest" | "signature" | "embedded"
	Severity    string `json:"severity"` // "critical" | "high" | "warning" | "info"
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	ScoreImpact int    `json:"score_impact"`
}

// JarAnalysisResult is the structural signature verdict and evidence report for one JAR file.
type JarAnalysisResult struct {
	Path            string               `json:"path"`
	FileName        string               `json:"file_name"`
	SizeBytes       int64                `json:"size_bytes"`
	ModTime         time.Time            `json:"mod_time"`
	SHA256          string               `json:"sha256"`
	SHA1            string               `json:"sha1"`
	Loader          string               `json:"loader"` // "Fabric" | "NeoForge" | "Forge" | "Hybrid" | "JavaAgent" | "Unknown"
	ModIDs          []string             `json:"mod_ids,omitempty"`
	ModName         string               `json:"mod_name,omitempty"`
	ModVersion      string               `json:"mod_version,omitempty"`
	DisguisedExt    bool                 `json:"disguised_ext,omitempty"`
	RiskScore       int                  `json:"risk_score"`
	Verdict         string               `json:"verdict"` // "cheat" | "suspicious" | "policy" | "clean" | "verified_clean"
	MatchedRules    []string             `json:"matched_rules,omitempty"`
	Evidence        []EvidenceItem       `json:"evidence,omitempty"`
	ClassCount      int                  `json:"class_count"`
	MixinClassCount int                  `json:"mixin_class_count"`
	ObfuscatedRatio float64              `json:"obfuscated_ratio"`
	NestedJars      []JarAnalysisResult  `json:"nested_jars,omitempty"`
	Modrinth        ModrinthVerification `json:"modrinth,omitempty"`
	Error           string               `json:"error,omitempty"`
}

var (
	tomlIDRe      = regexp.MustCompile(`(?m)^\s*modId\s*=\s*"([^"]+)"`)
	tomlNameRe    = regexp.MustCompile(`(?m)^\s*displayName\s*=\s*"([^"]+)"`)
	tomlVersionRe = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]+)"`)
)

// AnalyzeJarFile opens a JAR file on disk (read-only) and runs strict signature-based structural analysis.
func AnalyzeJarFile(ctx context.Context, path string, db *rules.Database, policy rules.ServerPolicy, modrinth *ModrinthClient, disguisedExt bool) JarAnalysisResult {
	info, err := os.Stat(path)
	res := JarAnalysisResult{
		Path:         path,
		FileName:     filepath.Base(path),
		DisguisedExt: disguisedExt,
		Loader:       "Unknown",
		Verdict:      "clean",
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.SizeBytes = info.Size()
	res.ModTime = info.ModTime()

	if info.Size() > 250*1024*1024 {
		res.Error = "Dosya 250 MB sınırını aştığı için atlandı"
		return res
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	return AnalyzeJarBytes(ctx, path, raw, info.ModTime(), db, policy, modrinth, disguisedExt, 0)
}

// AnalyzeJarBytes performs strict structural signature analysis in memory (zero heuristic false positives).
// A JAR is ONLY flagged if it matches a defined cheat/policy rule (by SHA-256, Mod ID, Java package path,
// Mixin config file, Constant Pool signature, nested Jar-in-Jar match, or disguised mod extension).
func AnalyzeJarBytes(ctx context.Context, virtualPath string, raw []byte, modTime time.Time, db *rules.Database, policy rules.ServerPolicy, modrinth *ModrinthClient, disguisedExt bool, depth int) JarAnalysisResult {
	s256 := sha256.Sum256(raw)
	s1 := sha1.Sum(raw)
	sha256Hex := hex.EncodeToString(s256[:])
	sha1Hex := hex.EncodeToString(s1[:])

	res := JarAnalysisResult{
		Path:         virtualPath,
		FileName:     filepath.Base(virtualPath),
		SizeBytes:    int64(len(raw)),
		ModTime:      modTime,
		SHA256:       sha256Hex,
		SHA1:         sha1Hex,
		Loader:       "Unknown",
		DisguisedExt: disguisedExt,
		Verdict:      "clean",
	}

	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		res.Error = "Geçerli ZIP/JAR yapısı okunamadı: " + err.Error()
		return res
	}

	// Layer 1: Exact SHA-256 rule match (immune to file renaming)
	for _, r := range db.Cheats {
		for _, h := range r.SHA256 {
			if strings.EqualFold(h, sha256Hex) {
				res.applyRuleMatch(r, policy, "hash", fmt.Sprintf("Kesin SHA-256 eşleşmesi (%s)", sha256Hex[:16]))
			}
		}
	}

	// Optional online Modrinth SHA-1 badge (informational)
	if depth == 0 && policy.OnlineModrinth && modrinth != nil {
		res.Modrinth = modrinth.VerifySHA1(ctx, sha1Hex)
	}

	var (
		hasFabric         bool
		hasNeoForge       bool
		hasForge          bool
		modIDSet          = map[string]struct{}{}
		mixinFiles        = map[string]struct{}{}
		nestedEntries     []*zip.File
		obfClassCount     = 0
		ruleStringMatched = map[string]string{} // ruleID -> matched constant pool string
		rulePkgMatched    = map[string]string{} // ruleID -> matched Java package path
		entryPointMeteor  = false
	)

	for _, f := range zr.File {
		name := strings.ReplaceAll(f.Name, "\\", "/")
		lower := strings.ToLower(name)

		switch {
		case name == "fabric.mod.json":
			hasFabric = true
			if b, err := readZipLimited(f, 512*1024); err == nil {
				parseFabricModJSON(b, &res, modIDSet, mixinFiles, &entryPointMeteor)
			}

		case lower == "meta-inf/neoforge.mods.toml":
			hasNeoForge = true
			if b, err := readZipLimited(f, 512*1024); err == nil {
				parseModsTOML(b, &res, modIDSet)
			}

		case lower == "meta-inf/mods.toml":
			hasForge = true
			if b, err := readZipLimited(f, 512*1024); err == nil {
				parseModsTOML(b, &res, modIDSet)
			}

		case lower == "meta-inf/manifest.mf":
			if b, err := readZipLimited(f, 128*1024); err == nil {
				mf := string(b)
				for _, line := range strings.Split(mf, "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, "MixinConfigs:") {
						cfgs := strings.TrimSpace(strings.TrimPrefix(line, "MixinConfigs:"))
						for _, c := range strings.Split(cfgs, ",") {
							c = strings.TrimSpace(c)
							if c != "" {
								mixinFiles[filepath.Base(c)] = struct{}{}
							}
						}
					}
				}
			}

		case strings.HasSuffix(lower, ".mixins.json") || strings.HasSuffix(lower, "mixins.json"):
			mixinFiles[filepath.Base(name)] = struct{}{}

		case strings.HasSuffix(lower, ".jar") && depth < 2:
			nestedEntries = append(nestedEntries, f)

		case strings.HasSuffix(lower, ".class"):
			res.ClassCount++

			// Structural Java package path match against defined rules (works even if JAR & Mod ID are renamed!)
			for _, r := range db.Cheats {
				if _, already := rulePkgMatched[r.ID]; already {
					continue
				}
				for _, pkg := range r.Packages {
					if pkg != "" && (strings.HasPrefix(name, pkg) || strings.Contains(name, "/"+pkg)) {
						rulePkgMatched[r.ID] = pkg
						break
					}
				}
			}

			// Parse JVM .class Constant Pool for defined cheat strings & stats
			b, err := readZipLimited(f, 3*1024*1024)
			if err != nil {
				continue
			}
			ci, err := bytecode.ParseClass(b)
			if err != nil {
				continue
			}

			if ci.HasMixinAnnotation {
				res.MixinClassCount++
			}
			if ci.IsObfuscatedName {
				obfClassCount++
			}

			for _, u := range ci.Utf8Entries {
				for _, r := range db.Cheats {
					if _, already := ruleStringMatched[r.ID]; already {
						continue
					}
					for _, sig := range r.Strings {
						if sig != "" && strings.Contains(u, sig) {
							ruleStringMatched[r.ID] = sig
							break
						}
					}
				}
			}
		}
	}

	// Loader label
	switch {
	case hasFabric && (hasNeoForge || hasForge):
		res.Loader = "Hybrid (Fabric+Forge/NeoForge)"
	case hasFabric:
		res.Loader = "Fabric"
	case hasNeoForge:
		res.Loader = "NeoForge"
	case hasForge:
		res.Loader = "Forge"
	}

	for id := range modIDSet {
		res.ModIDs = append(res.ModIDs, id)
	}
	sort.Strings(res.ModIDs)

	if res.ClassCount > 0 {
		res.ObfuscatedRatio = float64(obfClassCount) / float64(res.ClassCount)
	}

	// Apply ONLY defined signature rule matches (Mod ID, Meteor entrypoint, Java package, Mixin config, Constant Pool string)
	if entryPointMeteor {
		for _, r := range db.Cheats {
			if r.ID == "meteor-client" {
				res.applyRuleMatch(r, policy, "manifest", "fabric.mod.json içinde 'entrypoints.meteor' (Meteor Client / Addon) bulundu")
			}
		}
	}

	for _, r := range db.Cheats {
		for _, mid := range r.ModIDs {
			if _, ok := modIDSet[strings.ToLower(mid)]; ok {
				res.applyRuleMatch(r, policy, "manifest", fmt.Sprintf("Mod ID eşleşmesi: '%s'", mid))
			}
		}
		if pkg, ok := rulePkgMatched[r.ID]; ok {
			res.applyRuleMatch(r, policy, "signature", fmt.Sprintf("Java paket yolu eşleşmesi: '%s'", pkg))
		}
		for _, mf := range r.MixinFiles {
			if _, ok := mixinFiles[mf]; ok {
				res.applyRuleMatch(r, policy, "manifest", fmt.Sprintf("Mixin yapılandırma dosyası eşleşmesi: '%s'", mf))
			}
		}
		if sig, ok := ruleStringMatched[r.ID]; ok {
			res.applyRuleMatch(r, policy, "signature", fmt.Sprintf("Bytecode Constant Pool imza eşleşmesi: '%s'", sig))
		}
	}

	// Recursive Jar-in-Jar scan (catches defined cheats hidden inside META-INF/jars/ or META-INF/jarjar/)
	for _, nf := range nestedEntries {
		nb, err := readZipLimited(nf, 50*1024*1024)
		if err != nil {
			continue
		}
		nestedPath := virtualPath + "!/" + nf.Name
		nestedRes := AnalyzeJarBytes(ctx, nestedPath, nb, modTime, db, policy, nil, false, depth+1)
		if nestedRes.Verdict == "cheat" || nestedRes.Verdict == "policy" {
			res.NestedJars = append(res.NestedJars, nestedRes)
			if nestedRes.RiskScore > res.RiskScore {
				sev := "critical"
				if nestedRes.Verdict == "policy" {
					sev = "warning"
				}
				res.addEvidence(EvidenceItem{
					Layer:       "embedded",
					Severity:    sev,
					Title:       fmt.Sprintf("Gömülü Jar-in-Jar İçinde Tanımlı Kural Eşleşmesi (%s)", filepath.Base(nf.Name)),
					Detail:      fmt.Sprintf("'%s' içinde eşleşen kural: %s", nf.Name, strings.Join(nestedRes.MatchedRules, ", ")),
					ScoreImpact: nestedRes.RiskScore,
				})
			}
		}
	}

	// Flag disguised file extension (e.g. a real mod JAR intentionally renamed to .png/.txt/.dat inside mods/)
	if disguisedExt {
		if res.RiskScore > 0 {
			res.addEvidence(EvidenceItem{
				Layer:       "embedded",
				Severity:    "critical",
				Title:       "Gizlenmiş Dosya Uzantısı",
				Detail:      fmt.Sprintf("Tanımlı hile JAR'ı '%s' uzantısıyla gizlenmiş (gerçekte ZIP/JAR arşivi).", filepath.Ext(res.FileName)),
				ScoreImpact: 0,
			})
		} else if hasFabric || hasForge || hasNeoForge {
			res.addEvidence(EvidenceItem{
				Layer:       "embedded",
				Severity:    "warning",
				Title:       "Uzantısı Değiştirilmiş Minecraft Mod JAR'ı",
				Detail:      fmt.Sprintf("Dosya '%s' uzantısına sahip ancak içinde Minecraft mod manifesti barındırıyor — manuel kontrol önerilir.", filepath.Ext(res.FileName)),
				ScoreImpact: 45,
			})
		}
	}

	res.finalizeVerdict()
	return res
}

func (r *JarAnalysisResult) addEvidence(ev EvidenceItem) {
	r.Evidence = append(r.Evidence, ev)
	r.RiskScore += ev.ScoreImpact
	if r.RiskScore > 100 {
		r.RiskScore = 100
	}
}

func (r *JarAnalysisResult) applyRuleMatch(rule rules.CheatRule, policy rules.ServerPolicy, layer, detail string) {
	score := rule.Score
	sev := rule.Severity

	if rule.Category == "policy" && rule.PolicyKey != "" {
		action := policy.ActionFor(rule.PolicyKey)
		switch action {
		case "allow":
			r.addEvidence(EvidenceItem{
				Layer:       layer,
				Severity:    "info",
				Title:       fmt.Sprintf("%s (Sunucu Politikası: Serbest)", rule.Name),
				Detail:      detail,
				ScoreImpact: 0,
			})
			return
		case "ban":
			sev = "critical"
			score = 95
		case "warn":
			sev = "warning"
			if score > 65 {
				score = 65
			}
		}
	}

	alreadyMatched := false
	for _, m := range r.MatchedRules {
		if m == rule.Name {
			alreadyMatched = true
			break
		}
	}
	if !alreadyMatched {
		r.MatchedRules = append(r.MatchedRules, rule.Name)
	} else {
		score = 0
	}

	r.addEvidence(EvidenceItem{
		Layer:       layer,
		Severity:    sev,
		Title:       fmt.Sprintf("Kural Eşleşmesi: %s", rule.Name),
		Detail:      detail,
		ScoreImpact: score,
	})
}

func (r *JarAnalysisResult) finalizeVerdict() {
	if r.RiskScore > 100 {
		r.RiskScore = 100
	}

	hasCritical := false
	hasPolicyOnly := false
	for _, ev := range r.Evidence {
		if ev.Severity == "critical" && ev.ScoreImpact > 0 {
			hasCritical = true
		}
		if ev.Severity == "warning" && ev.ScoreImpact > 0 && strings.Contains(ev.Title, "Sunucu Politikasına Bağlı") {
			hasPolicyOnly = true
		}
	}

	switch {
	case hasCritical || r.RiskScore >= 80:
		r.Verdict = "cheat"
	case hasPolicyOnly && r.RiskScore >= 40:
		r.Verdict = "policy"
	case r.RiskScore >= 40:
		r.Verdict = "suspicious"
	case r.Modrinth.Verified:
		r.Verdict = "verified_clean"
	default:
		r.Verdict = "clean"
	}
}

func parseFabricModJSON(b []byte, res *JarAnalysisResult, modIDSet, mixinFiles map[string]struct{}, entryPointMeteor *bool) {
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return
	}
	if id, ok := raw["id"].(string); ok && id != "" {
		modIDSet[strings.ToLower(id)] = struct{}{}
	}
	if name, ok := raw["name"].(string); ok && name != "" {
		res.ModName = name
	}
	if ver, ok := raw["version"].(string); ok && ver != "" {
		res.ModVersion = ver
	}
	if mixins, ok := raw["mixins"].([]any); ok {
		for _, m := range mixins {
			switch v := m.(type) {
			case string:
				mixinFiles[filepath.Base(v)] = struct{}{}
			case map[string]any:
				if cfg, ok := v["config"].(string); ok {
					mixinFiles[filepath.Base(cfg)] = struct{}{}
				}
			}
		}
	}
	if eps, ok := raw["entrypoints"].(map[string]any); ok {
		if _, hasMeteor := eps["meteor"]; hasMeteor {
			*entryPointMeteor = true
		}
	}
}

func parseModsTOML(b []byte, res *JarAnalysisResult, modIDSet map[string]struct{}) {
	txt := string(b)
	for _, m := range tomlIDRe.FindAllStringSubmatch(txt, -1) {
		if len(m) > 1 {
			id := strings.ToLower(m[1])
			if id != "minecraft" && id != "forge" && id != "neoforge" {
				modIDSet[id] = struct{}{}
			}
		}
	}
	if res.ModName == "" {
		if m := tomlNameRe.FindStringSubmatch(txt); len(m) > 1 {
			res.ModName = m[1]
		}
	}
	if res.ModVersion == "" {
		if m := tomlVersionRe.FindStringSubmatch(txt); len(m) > 1 {
			res.ModVersion = m[1]
		}
	}
}

func readZipLimited(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit))
}
