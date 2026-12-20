//go:build !windows

package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

func scanSystemArtifacts(db *rules.Database) (hits []ArtifactHit, pfStatus, bamStatus, recStatus string) {
	pfStatus = "Prefetch yalnızca Windows'ta bulunur (atlandı)"
	bamStatus = "BAM Registry yalnızca Windows'ta bulunur (atlandı)"

	// Check Linux/freedesktop Trash (~/.local/share/Trash/info)
	home, _ := os.UserHomeDir()
	trashDir := filepath.Join(home, ".local", "share", "Trash", "info")
	entries, err := os.ReadDir(trashDir)
	if err != nil {
		return nil, pfStatus, bamStatus, "Çöp Kutusu kaydı bulunamadı"
	}

	for _, e := range entries {
		lower := strings.ToLower(e.Name())
		info, _ := e.Info()
		if strings.Contains(lower, ".jar") {
			hits = append(hits, ArtifactHit{
				Source:    "RecycleBin",
				Name:      strings.TrimSuffix(e.Name(), ".trashinfo"),
				Path:      filepath.Join(trashDir, e.Name()),
				Timestamp: info.ModTime(),
				Severity:  "high",
				Reason:    fmt.Sprintf("Çöp Kutusu'nda silinmiş JAR dosyası bulundu: %s", e.Name()),
			})
			continue
		}
		for _, kw := range db.ExternalExeKeywords {
			if strings.Contains(lower, kw.Keyword) {
				hits = append(hits, ArtifactHit{
					Source:    "RecycleBin",
					Name:      e.Name(),
					Path:      filepath.Join(trashDir, e.Name()),
					Timestamp: info.ModTime(),
					Severity:  kw.Severity,
					Reason:    fmt.Sprintf("Çöp Kutusu'nda '%s' izi bulundu", kw.Label),
				})
				break
			}
		}
	}

	return hits, pfStatus, bamStatus, fmt.Sprintf("Çöp Kutusu'nda %d kayıt incelendi", len(entries))
}

func isRunningAsAdmin() bool {
	return os.Geteuid() == 0
}
