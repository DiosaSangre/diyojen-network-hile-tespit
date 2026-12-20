package scanner

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/jarsentinel/jarsentinel/internal/analyzer"
	"github.com/jarsentinel/jarsentinel/internal/rules"
)

// ScanOptions configures what phases and locations to include in a scan.
type ScanOptions struct {
	FullDisk       bool     `json:"full_disk"`
	ExtraDirs      []string `json:"extra_dirs,omitempty"`
	OnlyExtraDirs  bool     `json:"only_extra_dirs,omitempty"`
	IncludePhase2  bool     `json:"include_phase2"`
	IncludePhase3  bool     `json:"include_phase3"`
	IncludeBrowser bool     `json:"include_browser"`
}

// DefaultScanOptions enables all 3 phases with fast smart disk scanning.
func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		FullDisk:       false,
		IncludePhase2:  true,
		IncludePhase3:  true,
		IncludeBrowser: true,
	}
}

// ProgressEvent is streamed over SSE to the UI while scanning.
type ProgressEvent struct {
	Phase   int    `json:"phase"`
	Step    string `json:"step"`
	Percent int    `json:"percent"`
}

// ScanSummary holds high-level counts for the dashboard traffic-light cards.
type ScanSummary struct {
	CheatsFound      int `json:"cheats_found"`
	SuspiciousFound  int `json:"suspicious_found"`
	PolicyAlerts     int `json:"policy_alerts"`
	CleanJars        int `json:"clean_jars"`
	ProcessAlerts    int `json:"process_alerts"`
	ArtifactAlerts   int `json:"artifact_alerts"`
	BrowserAlerts    int `json:"browser_alerts"`
	TotalJarsScanned int `json:"total_jars_scanned"`
}

// ScanReport is the complete structured output of a 3-phase JarSentinel scan.
type ScanReport struct {
	ScanID         string       `json:"scan_id"`
	ToolVersion    string       `json:"tool_version"`
	StartedAt      time.Time    `json:"started_at"`
	FinishedAt     time.Time    `json:"finished_at"`
	DurationMs     int64        `json:"duration_ms"`
	HostOS         string       `json:"host_os"`
	Hostname       string       `json:"hostname"`
	IsAdmin        bool         `json:"is_admin"`
	OverallVerdict string       `json:"overall_verdict"` // "CHEAT_DETECTED" | "SUSPICIOUS" | "POLICY_WARNING" | "CLEAN"
	OverallScore   int          `json:"overall_score"`
	Summary        ScanSummary  `json:"summary"`
	Phase1         Phase1Result `json:"phase1"`
	Phase2         Phase2Result `json:"phase2"`
	Phase3         Phase3Result `json:"phase3"`
}

// Engine orchestrates all 3 scanning phases.
type Engine struct {
	Store    *rules.Store
	Modrinth *analyzer.ModrinthClient
}

// NewEngine constructs a ready-to-run 3-phase scan engine.
func NewEngine(store *rules.Store) *Engine {
	return &Engine{
		Store:    store,
		Modrinth: analyzer.NewModrinthClient(),
	}
}

// Run executes the full 3-phase scan and emits live progress updates.
func (e *Engine) Run(ctx context.Context, opts ScanOptions, onProgress func(ProgressEvent)) *ScanReport {
	emit := func(ev ProgressEvent) {
		if onProgress != nil {
			onProgress(ev)
		}
	}

	start := time.Now()
	host, _ := os.Hostname()
	db, policy := e.Store.Snapshot()

	rep := &ScanReport{
		ScanID:         fmt.Sprintf("DN-%s", start.Format("20060102-150405")),
		ToolVersion:    "1.0.0",
		StartedAt:      start,
		HostOS:         runtime.GOOS + "/" + runtime.GOARCH,
		Hostname:       host,
		IsAdmin:        isRunningAsAdmin(),
		OverallVerdict: "CLEAN",
	}

	// Step A: Inspect active Java processes first so any hidden --gameDir is automatically fed into Phase 1!
	var extraGameDirs []string
	var gameStartTimes []time.Time
	if opts.IncludePhase2 {
		emit(ProgressEvent{Phase: 2, Step: "Aktif Minecraft / JVM süreçleri (javaw.exe) taranıyor...", Percent: 5})
		procs, status := scanActiveJavaProcesses(&db)
		rep.Phase2.Processes = procs
		rep.Phase2.Status = status
		for _, p := range procs {
			if p.GameDir != "" {
				extraGameDirs = append(extraGameDirs, p.GameDir)
			}
			if !p.StartTime.IsZero() && p.IsMinecraft {
				gameStartTimes = append(gameStartTimes, p.StartTime)
			}
		}
	} else {
		rep.Phase2.Status = "Faz 2 devre dışı bırakıldı"
	}

	// Step B: Phase 1 — Launchers, Disk/Magic-Byte JARs, 5-Layer Bytecode Engine, XRay Resource Packs, NTFS USN Journal
	rep.Phase1 = RunPhase1(ctx, opts, extraGameDirs, gameStartTimes, &db, policy, e.Modrinth, emit)

	// Step C: Complete Phase 2 with latest.log analysis on all discovered launchers
	if opts.IncludePhase2 {
		emit(ProgressEvent{Phase: 2, Step: "Minecraft latest.log Mixin & mod yükleme izleri inceleniyor...", Percent: 74})
		rep.Phase2.LogFindings = ScanLatestLogs(rep.Phase1.Launchers, &db)
	}

	// Step D: Phase 3 — Windows Prefetch, BAM Registry, Recycle Bin, Recent & Read-Only Browser History
	if opts.IncludePhase3 {
		emit(ProgressEvent{Phase: 3, Step: "Sistem izleri (Prefetch, BAM, Geri Dönüşüm Kutusu, Recent) taranıyor...", Percent: 82})
		hits, pfSt, bamSt, recSt := scanSystemArtifacts(&db)
		rep.Phase3.Artifacts = hits
		rep.Phase3.PrefetchStatus = pfSt
		rep.Phase3.BAMStatus = bamSt
		rep.Phase3.RecycleStatus = recSt

		if opts.IncludeBrowser {
			emit(ProgressEvent{Phase: 3, Step: "Tarayıcı indirme geçmişinde .jar ve hile alan adları kontrol ediliyor...", Percent: 92})
			bHits, bSt := ScanBrowserHistory(&db)
			rep.Phase3.BrowserHits = bHits
			rep.Phase3.BrowserStatus = bSt
		} else {
			rep.Phase3.BrowserStatus = "Tarayıcı geçmişi taraması kapalı"
		}
	} else {
		rep.Phase3.PrefetchStatus = "Faz 3 devre dışı bırakıldı"
		rep.Phase3.BAMStatus = "Faz 3 devre dışı bırakıldı"
		rep.Phase3.RecycleStatus = "Faz 3 devre dışı bırakıldı"
		rep.Phase3.BrowserStatus = "Faz 3 devre dışı bırakıldı"
	}

	// Finalize scores & overall verdict
	computeOverallSummary(rep)
	rep.FinishedAt = time.Now()
	rep.DurationMs = rep.FinishedAt.Sub(start).Milliseconds()

	emit(ProgressEvent{Phase: 3, Step: "Tarama tamamlandı!", Percent: 100})
	return rep
}

func computeOverallSummary(rep *ScanReport) {
	s := ScanSummary{
		TotalJarsScanned: rep.Phase1.TotalJarsScanned,
	}
	maxScore := 0

	for _, j := range rep.Phase1.Jars {
		if j.RiskScore > maxScore {
			maxScore = j.RiskScore
		}
		switch j.Verdict {
		case "cheat":
			s.CheatsFound++
		case "suspicious":
			s.SuspiciousFound++
		case "policy":
			s.PolicyAlerts++
		default:
			s.CleanJars++
		}
	}

	for _, rp := range rep.Phase1.ResourcePacks {
		if rp.Score > maxScore {
			maxScore = rp.Score
		}
		if rp.Severity == "critical" {
			s.CheatsFound++
		} else {
			s.SuspiciousFound++
		}
	}

	for _, ct := range rep.Phase1.ConfigTraces {
		s.ArtifactAlerts++
		if maxScore < 75 {
			maxScore = 75
		}
		_ = ct
	}
	for _, ta := range rep.Phase1.TimestampAnomalies {
		if ta.Severity == "info" {
			continue
		}
		s.ArtifactAlerts++
		if ta.Severity == "warning" && maxScore < 45 {
			maxScore = 45
		}
	}
	for _, usn := range rep.Phase1.USNEvents {
		s.ArtifactAlerts++
		if usn.Severity == "critical" && maxScore < 85 {
			maxScore = 85
		} else if usn.Severity == "high" && maxScore < 65 {
			maxScore = 65
		}
	}

	for _, p := range rep.Phase2.Processes {
		for _, fl := range p.SuspiciousFlags {
			if fl.Severity == "info" {
				continue
			}
			s.ProcessAlerts++
			if fl.Severity == "critical" && maxScore < 95 {
				maxScore = 95
			} else if maxScore < 70 {
				maxScore = 70
			}
		}
		for _, m := range p.SuspiciousModules {
			if m.Severity == "info" {
				continue
			}
			s.ProcessAlerts++
			if m.Severity == "critical" && maxScore < 95 {
				maxScore = 95
			} else if maxScore < 75 {
				maxScore = 75
			}
		}
	}
	for _, lf := range rep.Phase2.LogFindings {
		s.ProcessAlerts++
		if lf.Severity == "critical" && maxScore < 90 {
			maxScore = 90
		}
	}

	for _, a := range rep.Phase3.Artifacts {
		if a.Severity == "info" {
			continue
		}
		s.ArtifactAlerts++
		if a.Severity == "critical" && maxScore < 90 {
			maxScore = 90
		} else if a.Severity == "high" && maxScore < 65 {
			maxScore = 65
		}
	}
	for _, b := range rep.Phase3.BrowserHits {
		s.BrowserAlerts++
		if b.Severity == "critical" && maxScore < 85 {
			maxScore = 85
		} else if maxScore < 50 {
			maxScore = 50
		}
	}

	rep.Summary = s
	rep.OverallScore = maxScore

	switch {
	case s.CheatsFound > 0 || maxScore >= 85:
		rep.OverallVerdict = "CHEAT_DETECTED"
	case s.SuspiciousFound > 0 || s.ProcessAlerts > 0 || s.ArtifactAlerts > 0 || maxScore >= 45:
		rep.OverallVerdict = "SUSPICIOUS"
	case s.PolicyAlerts > 0 || s.BrowserAlerts > 0:
		rep.OverallVerdict = "POLICY_WARNING"
	default:
		rep.OverallVerdict = "CLEAN"
	}
}
