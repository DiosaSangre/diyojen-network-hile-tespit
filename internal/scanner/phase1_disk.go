package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jarsentinel/jarsentinel/internal/analyzer"
	"github.com/jarsentinel/jarsentinel/internal/rules"
)

// LauncherDir describes a discovered Minecraft or third-party launcher directory.
type LauncherDir struct {
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	ModsDir     string    `json:"mods_dir,omitempty"`
	ModsModTime time.Time `json:"mods_mod_time,omitempty"`
}

// ConfigTrace reports a leftover cheat client config directory inside a Minecraft folder.
type ConfigTrace struct {
	Path     string    `json:"path"`
	Folder   string    `json:"folder"`
	ModTime  time.Time `json:"mod_time"`
	Severity string    `json:"severity"`
	Reason   string    `json:"reason"`
}

// TimestampAnomaly flags suspicious recent changes to a mods folder relative to scan or game start time.
type TimestampAnomaly struct {
	Path     string    `json:"path"`
	ModTime  time.Time `json:"mod_time"`
	Severity string    `json:"severity"`
	Reason   string    `json:"reason"`
}

// USNEvent reports a deleted or renamed .jar / cheat executable captured from Windows NTFS USN Journal.
type USNEvent struct {
	Drive     string    `json:"drive"`
	FileName  string    `json:"file_name"`
	Action    string    `json:"action"` // "DELETED" | "RENAMED_OLD" | "RENAMED_NEW"
	Timestamp time.Time `json:"timestamp"`
	Severity  string    `json:"severity"`
	Reason    string    `json:"reason"`
}

// Phase1Result holds all findings from Disk, Launcher, NTFS USN Journal, JAR, and XRay Resource Pack scans.
type Phase1Result struct {
	Launchers          []LauncherDir                  `json:"launchers"`
	TotalJarsScanned   int                            `json:"total_jars_scanned"`
	DisguisedJarsFound int                            `json:"disguised_jars_found"`
	Jars               []analyzer.JarAnalysisResult   `json:"jars"`
	ResourcePacks      []analyzer.ResourcePackFinding `json:"resource_packs,omitempty"`
	ConfigTraces       []ConfigTrace                  `json:"config_traces,omitempty"`
	TimestampAnomalies []TimestampAnomaly             `json:"timestamp_anomalies,omitempty"`
	USNEvents          []USNEvent                     `json:"usn_events,omitempty"`
	USNJournalStatus   string                         `json:"usn_journal_status"`
}

type jarCandidate struct {
	path         string
	disguisedExt bool
}

// DiscoverLaunchers automatically finds Minecraft and all major 3rd-party launcher directories.
func DiscoverLaunchers(extraDirs []string) []LauncherDir {
	seen := map[string]struct{}{}
	var out []LauncherDir

	addDir := func(name, dir string) {
		if dir == "" {
			return
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			abs = dir
		}
		key := strings.ToLower(abs)
		if _, ok := seen[key]; ok {
			return
		}
		st, err := os.Stat(abs)
		if err != nil || !st.IsDir() {
			return
		}
		seen[key] = struct{}{}

		ld := LauncherDir{Name: name, Path: abs}
		modsPath := filepath.Join(abs, "mods")
		if mst, err := os.Stat(modsPath); err == nil && mst.IsDir() {
			ld.ModsDir = modsPath
			ld.ModsModTime = mst.ModTime()
		}
		out = append(out, ld)
	}

	home, _ := os.UserHomeDir()
	appData := os.Getenv("APPDATA")
	if appData == "" && runtime.GOOS == "windows" {
		appData = filepath.Join(home, "AppData", "Roaming")
	}

	// Extra directories (e.g. from active javaw.exe --gameDir or user CLI args)
	for _, ed := range extraDirs {
		addDir("Özel / Aktif Oyun Dizini (--gameDir)", ed)
	}

	if runtime.GOOS == "windows" {
		addDir("Resmi Minecraft (.minecraft)", filepath.Join(appData, ".minecraft"))
		addDir("Feather Client", filepath.Join(appData, ".feather"))
		addDir("TLauncher", filepath.Join(appData, ".tlauncher"))
		addDir("Lunar Client", filepath.Join(home, ".lunarclient"))
		addDir("Badlion Client", filepath.Join(appData, "Badlion Client"))

		// Multi-instance launchers: discover each profile subfolder
		discoverInstances("PrismLauncher", filepath.Join(appData, "PrismLauncher", "instances"), ".minecraft", addDir)
		discoverInstances("MultiMC", filepath.Join(appData, "MultiMC", "instances"), ".minecraft", addDir)
		discoverInstances("Modrinth App", filepath.Join(appData, "ModrinthApp", "profiles"), "", addDir)
		discoverInstances("CurseForge", filepath.Join(home, "curseforge", "minecraft", "Instances"), "", addDir)
		discoverInstances("ATLauncher", filepath.Join(appData, "ATLauncher", "instances"), "", addDir)
	} else {
		addDir("Resmi Minecraft (.minecraft)", filepath.Join(home, ".minecraft"))
		addDir("Lunar Client", filepath.Join(home, ".lunarclient"))
		discoverInstances("PrismLauncher", filepath.Join(home, ".local", "share", "PrismLauncher", "instances"), ".minecraft", addDir)
		discoverInstances("Modrinth App", filepath.Join(home, ".config", "ModrinthApp", "profiles"), "", addDir)
		discoverInstances("MultiMC", filepath.Join(home, ".local", "share", "multimc", "instances"), ".minecraft", addDir)
	}

	return out
}

func discoverInstances(launcherName, root, sub string, addDir func(string, string)) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		target := filepath.Join(root, e.Name())
		if sub != "" {
			mcSub := filepath.Join(target, sub)
			if st, err := os.Stat(mcSub); err == nil && st.IsDir() {
				target = mcSub
			}
		}
		addDir(fmt.Sprintf("%s (%s)", launcherName, e.Name()), target)
	}
}

// RunPhase1 executes launcher discovery, parallel disk/magic-byte JAR scanning,
// NTFS USN journal check, XRay resource pack detection, config traces, and timestamp anomalies.
func RunPhase1(
	ctx context.Context,
	opts ScanOptions,
	extraGameDirs []string,
	gameStartTimes []time.Time,
	db *rules.Database,
	policy rules.ServerPolicy,
	modrinth *analyzer.ModrinthClient,
	emit func(ProgressEvent),
) Phase1Result {
	res := Phase1Result{}

	emit(ProgressEvent{Phase: 1, Step: "Launcher dizinleri keşfediliyor...", Percent: 10})
	if opts.OnlyExtraDirs {
		for _, ed := range opts.ExtraDirs {
			ld := LauncherDir{Name: "Hedef Dizin", Path: ed}
			modsPath := filepath.Join(ed, "mods")
			if mst, err := os.Stat(modsPath); err == nil && mst.IsDir() {
				ld.ModsDir = modsPath
				ld.ModsModTime = mst.ModTime()
			}
			res.Launchers = append(res.Launchers, ld)
		}
	} else {
		allExtra := append([]string{}, opts.ExtraDirs...)
		allExtra = append(allExtra, extraGameDirs...)
		res.Launchers = DiscoverLaunchers(allExtra)
	}

	// 1. Check Cheat Config Folders, XRay Resource Packs, and mods/ Timestamp Anomalies
	now := time.Now()
	for _, l := range res.Launchers {
		// Leftover cheat config folders
		for _, cfgName := range db.CheatConfigDirs {
			for _, candidate := range []string{
				filepath.Join(l.Path, cfgName),
				filepath.Join(l.Path, "config", cfgName),
			} {
				if st, err := os.Stat(candidate); err == nil && st.IsDir() {
					res.ConfigTraces = append(res.ConfigTraces, ConfigTrace{
						Path:     candidate,
						Folder:   cfgName,
						ModTime:  st.ModTime(),
						Severity: "high",
						Reason:   fmt.Sprintf("Bilinen hile client yapılandırma klasörü ('%s') bulundu — JAR silinmiş olsa bile hile kullanılmış olabilir!", cfgName),
					})
				}
			}
		}

		// XRay resource packs
		rpDir := filepath.Join(l.Path, "resourcepacks")
		if st, err := os.Stat(rpDir); err == nil && st.IsDir() {
			res.ResourcePacks = append(res.ResourcePacks, analyzer.ScanResourcePacksDir(rpDir)...)
		}

		// mods/ timestamp anomaly (informational unless changed AFTER Minecraft started)
		if l.ModsDir != "" && !l.ModsModTime.IsZero() {
			changedAfterStart := false
			for _, start := range gameStartTimes {
				if !start.IsZero() && l.ModsModTime.After(start.Add(15*time.Second)) {
					changedAfterStart = true
					res.TimestampAnomalies = append(res.TimestampAnomalies, TimestampAnomaly{
						Path:     l.ModsDir,
						ModTime:  l.ModsModTime,
						Severity: "warning",
						Reason:   fmt.Sprintf("mods klasörü Minecraft açıldıktan SONRA değiştirilmiş (Oyun başlangıcı: %s, Klasör değişimi: %s)", start.Format("15:04:05"), l.ModsModTime.Format("15:04:05")),
					})
					break
				}
			}
			if !changedAfterStart && now.Sub(l.ModsModTime) <= 20*time.Minute {
				res.TimestampAnomalies = append(res.TimestampAnomalies, TimestampAnomaly{
					Path:     l.ModsDir,
					ModTime:  l.ModsModTime,
					Severity: "info",
					Reason:   fmt.Sprintf("Bilgi: mods klasörü son %d dakika içinde güncellenmiş (%s).", int(now.Sub(l.ModsModTime).Minutes())+1, l.ModsModTime.Format("15:04:05")),
				})
			}
		}
	}

	// 2. Collect JAR & Disguised JAR candidates
	emit(ProgressEvent{Phase: 1, Step: "Disk ve klasörlerde JAR dosyaları taranıyor...", Percent: 22})
	candidates := collectJarCandidates(ctx, res.Launchers, opts)
	res.TotalJarsScanned = len(candidates)

	// 3. Parallel 5-layer JAR analysis using worker pool
	emit(ProgressEvent{
		Phase:   1,
		Step:    fmt.Sprintf("%d JAR dosyası 5 katmanlı bytecode motoruyla analiz ediliyor...", len(candidates)),
		Percent: 32,
	})

	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	if workers > 12 {
		workers = 12
	}

	jobs := make(chan jarCandidate, len(candidates))
	results := make([]analyzer.JarAnalysisResult, 0, len(candidates))
	var mu sync.Mutex
	var wg sync.WaitGroup
	processed := 0

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for jc := range jobs {
				if ctx.Err() != nil {
					return
				}
				r := analyzer.AnalyzeJarFile(ctx, jc.path, db, policy, modrinth, jc.disguisedExt)
				mu.Lock()
				results = append(results, r)
				if jc.disguisedExt {
					res.DisguisedJarsFound++
				}
				processed++
				if processed%5 == 0 || processed == len(candidates) {
					pct := 32
					if len(candidates) > 0 {
						pct = 32 + (processed*30)/len(candidates)
					}
					emit(ProgressEvent{
						Phase:   1,
						Step:    fmt.Sprintf("JAR analiz ediliyor (%d/%d): %s", processed, len(candidates), filepath.Base(jc.path)),
						Percent: pct,
					})
				}
				mu.Unlock()
			}
		}()
	}

	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)
	wg.Wait()

	// Sort JARs by RiskScore descending, then filename
	sort.Slice(results, func(i, j int) bool {
		if results[i].RiskScore != results[j].RiskScore {
			return results[i].RiskScore > results[j].RiskScore
		}
		return results[i].FileName < results[j].FileName
	})
	res.Jars = results

	// 4. Windows NTFS USN Journal (deleted / renamed .jar & cheat .exe in last 24h)
	emit(ProgressEvent{Phase: 1, Step: "NTFS USN Journal (silinen/yeniden adlandırılan dosyalar) kontrol ediliyor...", Percent: 64})
	usnEvents, usnStatus := scanNTFSUSNJournal(db)
	res.USNEvents = usnEvents
	res.USNJournalStatus = usnStatus

	return res
}

func collectJarCandidates(ctx context.Context, launchers []LauncherDir, opts ScanOptions) []jarCandidate {
	seen := map[string]struct{}{}
	var out []jarCandidate

	add := func(p string, disguised bool) {
		key := strings.ToLower(p)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, jarCandidate{path: p, disguisedExt: disguised})
	}

	// Priority scan: every launcher directory (mods, shaderpacks, config, root — skip huge vanilla libraries/assets)
	for _, l := range launchers {
		scanDirForJars(ctx, l.Path, true, true, 4, add)
	}

	// Common user directories where players hide or download cheat JARs
	if !opts.OnlyExtraDirs {
		home, _ := os.UserHomeDir()
		commonDirs := []string{
			filepath.Join(home, "Downloads"),
			filepath.Join(home, "Desktop"),
			filepath.Join(home, "Documents"),
			os.TempDir(),
		}
		for _, d := range commonDirs {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				scanDirForJars(ctx, d, false, true, 3, add)
			}
		}
	}

	// Extra explicitly specified scan roots
	for _, d := range opts.ExtraDirs {
		if st, err := os.Stat(d); err == nil {
			if st.IsDir() {
				scanDirForJars(ctx, d, true, true, 5, add)
			} else if strings.HasSuffix(strings.ToLower(d), ".jar") {
				add(d, false)
			}
		}
	}

	// Full disk sweep (Everything mode) if enabled
	if opts.FullDisk {
		for _, root := range getFullDiskRoots() {
			scanDirForJars(ctx, root, false, false, 12, add)
		}
	}

	return out
}

func scanDirForJars(ctx context.Context, root string, isLauncherDir bool, checkMagicDisguise bool, maxDepth int, add func(string, bool)) {
	rootClean := filepath.Clean(root)
	baseDepth := strings.Count(rootClean, string(os.PathSeparator))

	_ = filepath.WalkDir(rootClean, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return filepath.SkipAll
		}
		if err != nil {
			return nil
		}

		depth := strings.Count(path, string(os.PathSeparator)) - baseDepth
		if d.IsDir() {
			if depth > maxDepth {
				return filepath.SkipDir
			}
			name := strings.ToLower(d.Name())
			// Skip system / massive non-cheat directories for Everything-level speed
			if shouldSkipDir(name, isLauncherDir) && path != rootClean {
				return filepath.SkipDir
			}
			return nil
		}

		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".jar") {
			// Skip standard vanilla minecraft/lwjgl/netty/guava library jars unless inside mods/
			if isStandardLibraryJar(path) {
				return nil
			}
			add(path, false)
			return nil
		}

		// Magic-byte disguised JAR check (e.g. "optifine.png" or "cache.dat" that is actually a mod JAR)
		if checkMagicDisguise && isCandidateDisguiseExt(lower) {
			if info, err := d.Info(); err == nil && info.Size() >= 128 && info.Size() <= 25*1024*1024 {
				if isDisguisedModJar(path) {
					add(path, true)
				}
			}
		}

		return nil
	})
}

func shouldSkipDir(lowerName string, isLauncherDir bool) bool {
	if isLauncherDir {
		switch lowerName {
		case "assets", "saves", "screenshots", "logs", "crash-reports", "webcache", "webcache2", "runtime", "jre", "libraries":
			return true
		}
		return false
	}
	switch lowerName {
	case "windows", "program files", "program files (x86)", "programdata", "$recycle.bin",
		"system volume information", "node_modules", ".git", "proc", "sys", "dev", "usr", "lib", "var",
		"go", ".cargo", ".rustup", ".gradle", ".m2", "appdata", "android", "steamlibrary":
		return true
	}
	return false
}

func isStandardLibraryJar(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.Contains(norm, "/mods/") || strings.Contains(norm, "/downloads/") || strings.Contains(norm, "/desktop/") {
		return false
	}
	if strings.Contains(norm, "/libraries/") || strings.Contains(norm, "/runtime/") || strings.Contains(norm, "/.gradle/") || strings.Contains(norm, "/.m2/") {
		// Exception: Aristois hides inside libraries/me/deftware!
		if strings.Contains(norm, "deftware") || strings.Contains(norm, "aristois") || strings.Contains(norm, "baritone") {
			return false
		}
		return true
	}
	return false
}

func isCandidateDisguiseExt(lower string) bool {
	exts := []string{".png", ".jpg", ".dat", ".txt", ".tmp", ".bak", ".bin", ".cache", ".dll", ".cfg", ".json"}
	for _, e := range exts {
		if strings.HasSuffix(lower, e) {
			return true
		}
	}
	return !strings.Contains(lower, ".")
}

// isDisguisedModJar checks if a non-.jar file starts with ZIP magic (PK\x03\x04)
// AND contains Java .class files or Minecraft mod manifests.
func isDisguisedModJar(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	if !bytes.Equal(hdr[:], []byte{'P', 'K', 0x03, 0x04}) {
		return false
	}

	st, err := f.Stat()
	if err != nil {
		return false
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return false
	}
	for _, entry := range zr.File {
		ln := strings.ToLower(entry.Name)
		if ln == "fabric.mod.json" || ln == "meta-inf/mods.toml" || ln == "meta-inf/neoforge.mods.toml" {
			return true
		}
	}
	return false
}

func getFullDiskRoots() []string {
	if runtime.GOOS == "windows" {
		var roots []string
		for c := 'C'; c <= 'Z'; c++ {
			drive := fmt.Sprintf("%c:\\", c)
			if st, err := os.Stat(drive); err == nil && st.IsDir() {
				roots = append(roots, drive)
			}
		}
		return roots
	}
	home, _ := os.UserHomeDir()
	return []string{home}
}
