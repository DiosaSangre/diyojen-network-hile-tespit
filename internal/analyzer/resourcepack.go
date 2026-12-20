package analyzer

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResourcePackFinding reports a detected XRay resource pack (.zip or unpacked directory).
type ResourcePackFinding struct {
	Path               string   `json:"path"`
	Name               string   `json:"name"`
	Severity           string   `json:"severity"`
	Score              int      `json:"score"`
	TransparentBlocks  []string `json:"transparent_blocks"`
	Reason             string   `json:"reason"`
}

var xrayCheckBlocks = []string{
	"stone.json",
	"deepslate.json",
	"netherrack.json",
	"dirt.json",
	"andesite.json",
	"diorite.json",
	"granite.json",
	"grass_block.json",
	"sand.json",
	"gravel.json",
}

// ScanResourcePacksDir inspects .zip files and folders inside a Minecraft resourcepacks directory for XRay packs.
func ScanResourcePacksDir(dir string) []ResourcePackFinding {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var findings []ResourcePackFinding
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		if e.IsDir() {
			if f := checkXRayDir(full); f != nil {
				findings = append(findings, *f)
			}
		} else if strings.HasSuffix(strings.ToLower(e.Name()), ".zip") {
			if f := checkXRayZip(full); f != nil {
				findings = append(findings, *f)
			}
		}
	}
	return findings
}

func checkXRayZip(zipPath string) *ResourcePackFinding {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil
	}
	defer zr.Close()

	var transparent []string
	nameLower := strings.ToLower(filepath.Base(zipPath))

	for _, f := range zr.File {
		norm := strings.ToLower(strings.ReplaceAll(f.Name, "\\", "/"))
		if !strings.Contains(norm, "assets/minecraft/models/block/") {
			continue
		}
		base := filepath.Base(norm)
		if !isXRayWatchedBlock(base) {
			continue
		}
		b, err := readZipLimited(f, 64*1024)
		if err != nil {
			continue
		}
		if isModelHollowOrTransparent(b) {
			transparent = append(transparent, strings.TrimSuffix(base, ".json"))
		}
	}

	if len(transparent) >= 2 {
		return &ResourcePackFinding{
			Path:              zipPath,
			Name:              filepath.Base(zipPath),
			Severity:          "critical",
			Score:             95,
			TransparentBlocks: transparent,
			Reason:            fmt.Sprintf("XRay Resource Pack tespit edildi! %d temel blok modeli şeffaf/boş hale getirilmiş: %s", len(transparent), strings.Join(transparent, ", ")),
		}
	}

	if strings.Contains(nameLower, "xray") || strings.Contains(nameLower, "x-ray") {
		return &ResourcePackFinding{
			Path:     zipPath,
			Name:     filepath.Base(zipPath),
			Severity: "high",
			Score:    75,
			Reason:   "Kaynak paketi ismi XRay işaret ediyor — manuel inceleme önerilir.",
		}
	}

	return nil
}

func checkXRayDir(packDir string) *ResourcePackFinding {
	modelsDir := filepath.Join(packDir, "assets", "minecraft", "models", "block")
	var transparent []string
	for _, blk := range xrayCheckBlocks {
		b, err := os.ReadFile(filepath.Join(modelsDir, blk))
		if err != nil {
			continue
		}
		if isModelHollowOrTransparent(b) {
			transparent = append(transparent, strings.TrimSuffix(blk, ".json"))
		}
	}
	if len(transparent) >= 2 {
		return &ResourcePackFinding{
			Path:              packDir,
			Name:              filepath.Base(packDir),
			Severity:          "critical",
			Score:             95,
			TransparentBlocks: transparent,
			Reason:            fmt.Sprintf("Klasör XRay Resource Pack tespit edildi! Şeffaf/boş blok modelleri: %s", strings.Join(transparent, ", ")),
		}
	}
	return nil
}

func isXRayWatchedBlock(base string) bool {
	for _, blk := range xrayCheckBlocks {
		if base == blk {
			return true
		}
	}
	return false
}

// isModelHollowOrTransparent checks if a Minecraft block model JSON removes geometry (classic XRay pack trick).
func isModelHollowOrTransparent(b []byte) bool {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	// Classic XRay pack: {"elements": []} or {} with no parent
	if elems, ok := m["elements"]; ok {
		if arr, ok := elems.([]any); ok && len(arr) == 0 {
			return true
		}
	}
	_, hasParent := m["parent"]
	_, hasElements := m["elements"]
	if !hasParent && !hasElements {
		return true
	}
	if parent, ok := m["parent"].(string); ok {
		lp := strings.ToLower(parent)
		if strings.Contains(lp, "xray") || strings.Contains(lp, "empty") || strings.Contains(lp, "invisible") {
			return true
		}
	}
	return false
}
