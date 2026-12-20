package scanner

import "time"

// ArtifactHit represents a forensic trace discovered in Prefetch, BAM, Recycle Bin, or Recent files.
type ArtifactHit struct {
	Source    string    `json:"source"` // "Prefetch" | "BAM" | "RecycleBin" | "Recent"
	Name      string    `json:"name"`
	Path      string    `json:"path,omitempty"`
	Timestamp time.Time `json:"timestamp,omitempty"`
	Severity  string    `json:"severity"` // "critical" | "high" | "warning" | "info"
	Reason    string    `json:"reason"`
}

// BrowserHit represents a Minecraft .jar download or known cheat domain hit in browser history.
type BrowserHit struct {
	Browser  string `json:"browser"`
	Match    string `json:"match"`
	Kind     string `json:"kind"` // "cheat_domain" | "jar_download" | "cheat_exe"
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
}

// Phase3Result holds all Windows forensic and browser download history findings.
type Phase3Result struct {
	Artifacts       []ArtifactHit `json:"artifacts,omitempty"`
	BrowserHits     []BrowserHit  `json:"browser_hits,omitempty"`
	PrefetchStatus  string        `json:"prefetch_status"`
	BAMStatus       string        `json:"bam_status"`
	RecycleStatus   string        `json:"recycle_status"`
	BrowserStatus   string        `json:"browser_status"`
}
