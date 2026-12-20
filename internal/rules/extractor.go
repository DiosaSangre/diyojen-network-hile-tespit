package rules

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/jarsentinel/jarsentinel/internal/bytecode"
)

// ExtractedSignature summarizes everything statically extracted from a dropped JAR
// so staff can inspect and save it as a persistent cheat rule with 1 click.
type ExtractedSignature struct {
	SuggestedRule CheatRule `json:"suggested_rule"`
	ClassCount    int       `json:"class_count"`
	MixinCount    int       `json:"mixin_count"`
	SHA256        string    `json:"sha256"`
	Loader        string    `json:"loader"`
	Warnings      []string  `json:"warnings,omitempty"`
}

var nonSlugRe = regexp.MustCompile(`[^a-z0-9-]+`)
var tomlModIDRe = regexp.MustCompile(`(?m)^\s*modId\s*=\s*"([^"]+)"`)

// ExtractRuleFromJAR statically inspects a JAR byte buffer (never executes it)
// and generates a ready-to-save CheatRule with SHA-256, Mod IDs, root packages, and mixin configs.
func ExtractRuleFromJAR(filename string, raw []byte, customName, description string) (*ExtractedSignature, error) {
	sum := sha256.Sum256(raw)
	hashHex := hex.EncodeToString(sum[:])

	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("geçerli bir JAR/ZIP dosyası değil: %w", err)
	}

	modIDSet := map[string]struct{}{}
	mixinFileSet := map[string]struct{}{}
	pkgCounts := map[string]int{}
	keyStrings := map[string]struct{}{}
	loader := "Unknown / Custom"
	classCount := 0
	mixinCount := 0

	for _, f := range zr.File {
		name := strings.ReplaceAll(f.Name, "\\", "/")
		lower := strings.ToLower(name)

		switch {
		case name == "fabric.mod.json":
			loader = "Fabric"
			if b, err := readZipFileLimited(f, 512*1024); err == nil {
				var fm struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				}
				if json.Unmarshal(b, &fm) == nil && fm.ID != "" {
					modIDSet[strings.ToLower(fm.ID)] = struct{}{}
					if customName == "" && fm.Name != "" {
						customName = fm.Name
					}
				}
			}
		case lower == "meta-inf/neoforge.mods.toml":
			loader = "NeoForge"
			if b, err := readZipFileLimited(f, 512*1024); err == nil {
				for _, m := range tomlModIDRe.FindAllStringSubmatch(string(b), -1) {
					if len(m) > 1 && m[1] != "minecraft" && m[1] != "neoforge" {
						modIDSet[strings.ToLower(m[1])] = struct{}{}
					}
				}
			}
		case lower == "meta-inf/mods.toml":
			if loader == "Unknown / Custom" {
				loader = "Forge"
			}
			if b, err := readZipFileLimited(f, 512*1024); err == nil {
				for _, m := range tomlModIDRe.FindAllStringSubmatch(string(b), -1) {
					if len(m) > 1 && m[1] != "minecraft" && m[1] != "forge" {
						modIDSet[strings.ToLower(m[1])] = struct{}{}
					}
				}
			}
		case strings.HasSuffix(lower, "mixins.json") || strings.HasSuffix(lower, ".mixins.json"):
			mixinFileSet[filepath.Base(name)] = struct{}{}
		case strings.HasSuffix(lower, ".class"):
			classCount++
			if pkg := extractRootPackage(name); pkg != "" {
				pkgCounts[pkg]++
			}
			if b, err := readZipFileLimited(f, 2*1024*1024); err == nil {
				if ci, err := bytecode.ParseClass(b); err == nil {
					if ci.HasMixinAnnotation {
						mixinCount++
					}
					for _, lit := range ci.StringLiterals {
						if isDistinctiveCheatToken(lit) {
							keyStrings[lit] = struct{}{}
						}
					}
				}
			}
		}
	}

	if customName == "" {
		base := strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
		customName = base
	}
	if description == "" {
		description = fmt.Sprintf("Kullanıcı tarafından eklenen özel hile imzası (%s)", filepath.Base(filename))
	}

	ruleID := "custom-" + nonSlugRe.ReplaceAllString(strings.ToLower(customName), "-")
	ruleID = strings.Trim(ruleID, "-")
	if ruleID == "custom" || ruleID == "" {
		ruleID = "custom-" + hashHex[:10]
	}

	// Pick top non-library root packages (exclude common shaded libs like org/json, com/google, kotlin, etc.)
	type pkgKV struct {
		pkg string
		cnt int
	}
	var pkgs []pkgKV
	for p, c := range pkgCounts {
		if !isCommonLibraryPackage(p) {
			pkgs = append(pkgs, pkgKV{pkg: p, cnt: c})
		}
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].cnt != pkgs[j].cnt {
			return pkgs[i].cnt > pkgs[j].cnt
		}
		return pkgs[i].pkg < pkgs[j].pkg
	})
	var topPkgs []string
	for i := 0; i < len(pkgs) && i < 3; i++ {
		topPkgs = append(topPkgs, pkgs[i].pkg)
	}

	var warnings []string
	// Warn if the mod ID impersonates a legit mod so staff don't accidentally ban a legit mod ID!
	cleanModIDs := make([]string, 0, len(modIDSet))
	for id := range modIDSet {
		if isLegitCommonModID(id) {
			warnings = append(warnings, fmt.Sprintf("Bu JAR '%s' adlı bilinen bir temiz modu taklit ediyor; yanlış tespit olmaması için mod_id otomatik çıkarıldı, paket/hash imzası kullanılacak.", id))
			continue
		}
		cleanModIDs = append(cleanModIDs, id)
	}
	sort.Strings(cleanModIDs)

	mixinFiles := mapKeysSorted(mixinFileSet)
	distinctStrings := mapKeysSorted(keyStrings)
	if len(distinctStrings) > 8 {
		distinctStrings = distinctStrings[:8]
	}

	rule := CheatRule{
		ID:          ruleID,
		Name:        customName,
		Category:    "cheat",
		Severity:    "critical",
		Score:       100,
		Description: description,
		ModIDs:      cleanModIDs,
		Packages:    topPkgs,
		MixinFiles:  mixinFiles,
		Strings:     distinctStrings,
		SHA256:      []string{hashHex},
		Custom:      true,
	}

	return &ExtractedSignature{
		SuggestedRule: rule,
		ClassCount:    classCount,
		MixinCount:    mixinCount,
		SHA256:        hashHex,
		Loader:        loader,
		Warnings:      warnings,
	}, nil
}

func readZipFileLimited(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func extractRootPackage(classPath string) string {
	parts := strings.Split(classPath, "/")
	if len(parts) < 3 {
		return ""
	}
	// Take first 2 segments (e.g. "meteordevelopment/meteorclient/") unless generic TLD like com/net/org/me/dev/io
	if len(parts) >= 4 && isGenericPrefix(parts[0]) {
		return parts[0] + "/" + parts[1] + "/" + parts[2] + "/"
	}
	return parts[0] + "/" + parts[1] + "/"
}

func isGenericPrefix(s string) bool {
	switch s {
	case "com", "net", "org", "me", "dev", "io", "gg", "xyz", "ru", "de", "fr", "tr":
		return true
	}
	return false
}

func isCommonLibraryPackage(pkg string) bool {
	libs := []string{
		"org/objectweb/", "org/spongepowered/", "com/google/", "org/apache/",
		"io/netty/", "org/slf4j/", "kotlin/", "kotlinx/", "javax/", "java/",
		"org/json/", "com/mojang/", "net/fabricmc/", "net/neoforged/", "net/minecraftforge/",
		"org/lwjgl/", "it/unimi/", "org/jetbrains/", "com/fasterxml/", "org/yaml/",
	}
	for _, l := range libs {
		if strings.HasPrefix(pkg, l) {
			return true
		}
	}
	return false
}

func isLegitCommonModID(id string) bool {
	legit := map[string]bool{
		"sodium": true, "lithium": true, "iris": true, "krypton": true, "entityculling": true,
		"ferritecore": true, "immediatelyfast": true, "modmenu": true, "fabric-api": true,
		"cloth-config": true, "indium": true, "modernfix": true, "voicechat": true,
		"appleskin": true, "spark": true, "zoomify": true, "replaymod": true,
	}
	return legit[id]
}

func isDistinctiveCheatToken(s string) bool {
	if len(s) < 6 || len(s) > 48 {
		return false
	}
	lower := strings.ToLower(s)
	keywords := []string{
		"killaura", "autototem", "triggerbot", "aimassist", "autocrystal",
		"anchormacro", "maceswap", "selfdestruct", "hitbox", "silentaim",
		"crystaloptimizer", "autoweapon", "shieldbreaker", "fakelag", "scaffold",
	}
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func mapKeysSorted(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
