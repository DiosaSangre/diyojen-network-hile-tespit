//go:build linux

package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

func scanActiveJavaProcesses(db *rules.Database) ([]JavaProcessInfo, string) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, "/proc okunamadı: " + err.Error()
	}

	var procs []JavaProcessInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		procDir := filepath.Join("/proc", e.Name())
		commBytes, err := os.ReadFile(filepath.Join(procDir, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commBytes))
		lower := strings.ToLower(comm)
		if lower != "java" && lower != "javaw" {
			continue
		}

		info := JavaProcessInfo{
			PID:  uint32(pid64),
			Name: comm,
		}
		if st, err := os.Stat(procDir); err == nil {
			info.StartTime = st.ModTime()
		}

		if cmdBytes, err := os.ReadFile(filepath.Join(procDir, "cmdline")); err == nil && len(cmdBytes) > 0 {
			rawParts := bytes.Split(cmdBytes, []byte{0})
			var args []string
			for _, p := range rawParts {
				if len(p) > 0 {
					args = append(args, string(p))
				}
			}
			parseJVMCommandLine(&info, args)
		}

		// Inspect mapped .so and .jar files from /proc/<pid>/maps
		if mf, err := os.Open(filepath.Join(procDir, "maps")); err == nil {
			seen := map[string]struct{}{}
			sc := bufio.NewScanner(mf)
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				if len(fields) < 6 {
					continue
				}
				p := fields[len(fields)-1]
				if !strings.HasPrefix(p, "/") {
					continue
				}
				if _, dup := seen[p]; dup {
					continue
				}
				seen[p] = struct{}{}
				if sm := inspectLoadedModulePath(p, db); sm != nil {
					info.SuspiciousModules = append(info.SuspiciousModules, *sm)
				}
			}
			info.LoadedModuleCount = len(seen)
			mf.Close()
		}

		procs = append(procs, info)
	}

	if len(procs) == 0 {
		return nil, "Aktif çalışan Minecraft / Java süreci bulunamadı"
	}
	return procs, fmt.Sprintf("%d aktif Java/Minecraft süreci incelendi", len(procs))
}
