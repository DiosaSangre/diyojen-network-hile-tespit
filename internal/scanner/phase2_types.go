package scanner

import (
	"fmt"
	"strings"
	"time"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

// SuspiciousModule reports an unusual DLL/SO or mapped JAR inside a running Minecraft JVM.
type SuspiciousModule struct {
	Path     string `json:"path"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
}

// JVMFlagFinding reports a suspicious JVM launch argument (-javaagent, -agentlib, etc.).
type JVMFlagFinding struct {
	Flag     string `json:"flag"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
}

// JavaProcessInfo describes an active Java/Minecraft process inspected in Phase 2.
type JavaProcessInfo struct {
	PID               uint32             `json:"pid"`
	Name              string             `json:"name"`
	StartTime         time.Time          `json:"start_time,omitempty"`
	CommandLine       string             `json:"command_line"`
	GameDir           string             `json:"game_dir,omitempty"`
	IsMinecraft       bool               `json:"is_minecraft"`
	SuspiciousFlags   []JVMFlagFinding   `json:"suspicious_flags,omitempty"`
	SuspiciousModules []SuspiciousModule `json:"suspicious_modules,omitempty"`
	LoadedModuleCount int                `json:"loaded_module_count"`
}

// Phase2Result holds active JVM process analysis and latest.log findings.
type Phase2Result struct {
	Processes   []JavaProcessInfo `json:"processes"`
	LogFindings []LogFinding      `json:"log_findings,omitempty"`
	Status      string            `json:"status"`
}

// parseJVMCommandLine extracts --gameDir and inspects JVM arguments for injection/tampering flags.
func parseJVMCommandLine(info *JavaProcessInfo, args []string) {
	full := strings.Join(args, " ")
	if info.CommandLine == "" {
		info.CommandLine = full
	}
	lowerFull := strings.ToLower(full)
	if strings.Contains(lowerFull, "minecraft") ||
		strings.Contains(lowerFull, "fabric") ||
		strings.Contains(lowerFull, "neoforge") ||
		strings.Contains(lowerFull, "forge") ||
		strings.Contains(lowerFull, "knotclient") ||
		strings.Contains(lowerFull, "--gamedir") {
		info.IsMinecraft = true
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		lower := strings.ToLower(arg)

		if lower == "--gamedir" && i+1 < len(args) {
			info.GameDir = strings.Trim(args[i+1], `"`)
		} else if strings.HasPrefix(lower, "--gamedir=") {
			info.GameDir = strings.Trim(arg[len("--gameDir="):], `"`)
		}

		if strings.HasPrefix(lower, "-javaagent:") {
			agentPath := arg[len("-javaagent:"):]
			// Exclude known harmless launcher wrappers if any; still flag custom agents
			sev := "critical"
			reason := fmt.Sprintf("JVM'ye harici JavaAgent enjekte edilmiş: '%s' — çalışma zamanında bytecode değiştirme (ghost client/injector) yöntemi!", agentPath)
			if strings.Contains(strings.ToLower(agentPath), "lunar") || strings.Contains(strings.ToLower(agentPath), "feather") {
				sev = "info"
				reason = fmt.Sprintf("Launcher JavaAgent tespit edildi (%s) — resmi launcher bileşeni olabilir, kontrol ediniz.", agentPath)
			}
			info.SuspiciousFlags = append(info.SuspiciousFlags, JVMFlagFinding{
				Flag:     arg,
				Severity: sev,
				Reason:   reason,
			})
		}

		if strings.HasPrefix(lower, "-agentlib:") || strings.HasPrefix(lower, "-agentpath:") {
			info.SuspiciousFlags = append(info.SuspiciousFlags, JVMFlagFinding{
				Flag:     arg,
				Severity: "critical",
				Reason:   "Native JVMTI Agent (-agentlib / -agentpath) tespit edildi — yüksek olasılıkla native ghost client enjeksiyonu!",
			})
		}

		if strings.Contains(lower, "jdwp") || strings.HasPrefix(lower, "-xrunjdwp") {
			info.SuspiciousFlags = append(info.SuspiciousFlags, JVMFlagFinding{
				Flag:     arg,
				Severity: "high",
				Reason:   "JVM Uzaktan Hata Ayıklama (JDWP) açık — canlı bellek/sınıf değiştirme için kullanılabilir.",
			})
		}

		if strings.Contains(lower, "disableattachmechanism") {
			info.SuspiciousFlags = append(info.SuspiciousFlags, JVMFlagFinding{
				Flag:     arg,
				Severity: "warning",
				Reason:   "-XX:+DisableAttachMechanism bayrağı aktif — harici JVM denetim araçlarının bağlanmasını engeller.",
			})
		}
	}
}

func inspectLoadedModulePath(modPath string, db *rules.Database) *SuspiciousModule {
	lower := strings.ToLower(strings.ReplaceAll(modPath, "\\", "/"))
	if lower == "" {
		return nil
	}

	// Only flag DLL/SO/JAR modules explicitly matching defined cheat/injector keywords
	for _, kw := range db.ExternalExeKeywords {
		if strings.Contains(lower, kw.Keyword) {
			return &SuspiciousModule{
				Path:     modPath,
				Severity: kw.Severity,
				Reason:   fmt.Sprintf("Çalışan Minecraft sürecinde tanımlı hile/enjeksiyon modülü ('%s') yüklü!", kw.Label),
			}
		}
	}

	return nil
}

// splitWindowsCommandLine splits a Windows command line respecting double quotes.
func splitWindowsCommandLine(cmd string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}
