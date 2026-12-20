package scanner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

// LogFinding reports a suspicious entry discovered in Minecraft's latest.log.
type LogFinding struct {
	LogPath  string `json:"log_path"`
	LineNum  int    `json:"line_num"`
	LineText string `json:"line_text"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
}

// ScanLatestLogs analyzes logs/latest.log inside each discovered Minecraft launcher folder.
func ScanLatestLogs(launchers []LauncherDir, db *rules.Database) []LogFinding {
	var findings []LogFinding
	seen := map[string]struct{}{}

	for _, l := range launchers {
		logPath := filepath.Join(l.Path, "logs", "latest.log")
		f, err := os.Open(logPath)
		if err != nil {
			continue
		}

		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNum := 0
		for sc.Scan() {
			lineNum++
			line := sc.Text()
			lower := strings.ToLower(line)

			// Match known cheat mod IDs / banners in startup mod list or Mixin logs
			for _, r := range db.Cheats {
				if r.Category != "cheat" {
					continue
				}
				for _, mid := range r.ModIDs {
					if len(mid) < 4 {
						continue
					}
					if strings.Contains(lower, "- "+mid+" ") || strings.Contains(lower, "("+mid+")") || strings.Contains(lower, "["+mid+"]") {
						key := logPath + ":" + r.ID
						if _, dup := seen[key]; !dup {
							seen[key] = struct{}{}
							findings = append(findings, LogFinding{
								LogPath:  logPath,
								LineNum:  lineNum,
								LineText: truncateStr(line, 220),
								Severity: "critical",
								Reason:   fmt.Sprintf("latest.log içinde '%s' hile modunun yüklendiğine dair kayıt bulundu.", r.Name),
							})
						}
					}
				}
				for _, mf := range r.MixinFiles {
					if strings.Contains(lower, strings.ToLower(mf)) {
						key := logPath + ":mixin:" + mf
						if _, dup := seen[key]; !dup {
							seen[key] = struct{}{}
							findings = append(findings, LogFinding{
								LogPath:  logPath,
								LineNum:  lineNum,
								LineText: truncateStr(line, 220),
								Severity: "critical",
								Reason:   fmt.Sprintf("latest.log içinde hile Mixin yapılandırması ('%s') yüklendiği görüldü.", mf),
							})
						}
					}
				}
			}

			// Detect explicit -javaagent / self-destruct / external injection log traces
			if strings.Contains(lower, "selfdestruct") || strings.Contains(lower, "self-destruct") {
				key := logPath + ":selfdestruct"
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					findings = append(findings, LogFinding{
						LogPath:  logPath,
						LineNum:  lineNum,
						LineText: truncateStr(line, 220),
						Severity: "critical",
						Reason:   "latest.log içinde Self-Destruct (kendini imha) kaydı tespit edildi!",
					})
				}
			}
		}
		f.Close()
	}

	return findings
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
