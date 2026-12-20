package scanner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

var (
	urlRe     = regexp.MustCompile(`https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,220}`)
	jarFileRe = regexp.MustCompile(`(?i)[a-zA-Z0-9._ -]{2,80}\.jar`)
)

type browserTarget struct {
	name string
	path string
}

// ScanBrowserHistory performs a pure-Go, zero-CGO, strictly read-only scan of Chromium & Firefox
// history databases ONLY for known cheat domains and .jar download references (never dumps personal browsing).
func ScanBrowserHistory(db *rules.Database) ([]BrowserHit, string) {
	targets := discoverBrowserDBs()
	if len(targets) == 0 {
		return nil, "Tarayıcı geçmiş veritabanı bulunamadı"
	}

	var hits []BrowserHit
	seen := map[string]struct{}{}
	scanned := 0

	for _, t := range targets {
		data, err := readFileSafely(t.path, 40*1024*1024)
		if err != nil || len(data) < 16 {
			continue
		}
		// Verify SQLite3 header
		if !bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
			continue
		}
		scanned++

		// Extract URLs from raw SQLite pages (zero-CGO, works even while browser is open via shared read!)
		urls := urlRe.FindAll(data, -1)
		for _, rawURL := range urls {
			u := string(rawURL)
			lower := strings.ToLower(u)

			// 1. Check known cheat client domains
			matchedDomain := ""
			for _, dom := range db.CheatDomains {
				if strings.Contains(lower, dom) {
					matchedDomain = dom
					break
				}
			}
			if matchedDomain != "" {
				key := t.name + "|dom|" + u
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					hits = append(hits, BrowserHit{
						Browser:  t.name,
						Match:    u,
						Kind:     "cheat_domain",
						Severity: "critical",
						Reason:   fmt.Sprintf("Tarayıcı geçmişinde bilinen hile sitesi (%s) kaydı bulundu.", matchedDomain),
					})
				}
				continue
			}

			// 2. Check .jar URLs ONLY when they contain explicit defined cheat client/mod keywords
			if strings.Contains(lower, ".jar") && containsAnyCheatWord(lower, db) {
				key := t.name + "|jar|" + u
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					hits = append(hits, BrowserHit{
						Browser:  t.name,
						Match:    u,
						Kind:     "jar_download",
						Severity: "critical",
						Reason:   "Tarayıcı geçmişinde tanımlı hile adı içeren .jar indirme bağlantısı bulundu!",
					})
				}
			}

			// 3. Check external cheat/autoclicker .exe URLs
			if strings.Contains(lower, ".exe") || strings.Contains(lower, ".zip") {
				for _, kw := range db.ExternalExeKeywords {
					if kw.Severity != "info" && strings.Contains(lower, kw.Keyword) {
						key := t.name + "|exe|" + u
						if _, dup := seen[key]; !dup {
							seen[key] = struct{}{}
							hits = append(hits, BrowserHit{
								Browser:  t.name,
								Match:    u,
								Kind:     "cheat_exe",
								Severity: kw.Severity,
								Reason:   fmt.Sprintf("Tarayıcı geçmişinde '%s' indirme/ziyaret kaydı bulundu.", kw.Label),
							})
						}
						break
					}
				}
			}

			if len(hits) >= 120 {
				break
			}
		}
	}

	return hits, fmt.Sprintf("%d tarayıcı profili yalnızca Minecraft .jar ve hile alan adları için salt-okunur tarandı", scanned)
}

func discoverBrowserDBs() []browserTarget {
	home, _ := os.UserHomeDir()
	var out []browserTarget

	addIfExists := func(name, p string) {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			out = append(out, browserTarget{name: name, path: p})
		}
	}

	if runtime.GOOS == "windows" {
		local := os.Getenv("LOCALAPPDATA")
		roaming := os.Getenv("APPDATA")
		addIfExists("Google Chrome", filepath.Join(local, "Google", "Chrome", "User Data", "Default", "History"))
		addIfExists("Microsoft Edge", filepath.Join(local, "Microsoft", "Edge", "User Data", "Default", "History"))
		addIfExists("Brave", filepath.Join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "History"))
		addIfExists("Opera", filepath.Join(roaming, "Opera Software", "Opera Stable", "History"))
		addIfExists("Opera GX", filepath.Join(roaming, "Opera Software", "Opera GX Stable", "History"))

		// Firefox profiles
		ffDir := filepath.Join(roaming, "Mozilla", "Firefox", "Profiles")
		if entries, err := os.ReadDir(ffDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					addIfExists("Firefox ("+e.Name()+")", filepath.Join(ffDir, e.Name(), "places.sqlite"))
				}
			}
		}
	} else {
		addIfExists("Google Chrome", filepath.Join(home, ".config", "google-chrome", "Default", "History"))
		addIfExists("Chromium", filepath.Join(home, ".config", "chromium", "Default", "History"))
		addIfExists("Brave", filepath.Join(home, ".config", "BraveSoftware", "Brave-Browser", "Default", "History"))
		addIfExists("Microsoft Edge", filepath.Join(home, ".config", "microsoft-edge", "Default", "History"))

		ffDir := filepath.Join(home, ".mozilla", "firefox")
		if entries, err := os.ReadDir(ffDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					addIfExists("Firefox ("+e.Name()+")", filepath.Join(ffDir, e.Name(), "places.sqlite"))
				}
			}
		}
	}

	return out
}

func readFileSafely(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func containsAnyCheatWord(lower string, db *rules.Database) bool {
	words := []string{
		"meteor-client", "meteorclient", "wurst", "liquidbounce", "thunderhack",
		"baritone", "doomsday", "prestigeclient", "rusherhack", "bleachhack",
		"aristois", "advanced-xray", "killaura", "autototem", "triggerbot",
		"autocrystal", "hitboxexpander", "anchormacro", "maceswap", "argonclient",
		"kryptonclient", "francium", "boze", "shoreline", "mathax", "waifuhax",
	}
	for _, w := range words {
		if strings.Contains(lower, w) {
			return true
		}
	}
	for _, kw := range db.ExternalExeKeywords {
		if kw.Severity != "info" && strings.Contains(lower, kw.Keyword) {
			return true
		}
	}
	return false
}
