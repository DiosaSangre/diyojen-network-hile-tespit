package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"sync"

	"github.com/jarsentinel/jarsentinel/internal/report"
	"github.com/jarsentinel/jarsentinel/internal/rules"
	"github.com/jarsentinel/jarsentinel/internal/scanner"
)

// Server hosts the embedded local desktop web UI and JSON/SSE API on 127.0.0.1.
type Server struct {
	Engine     *scanner.Engine
	mu         sync.RWMutex
	lastReport *scanner.ScanReport
	scanning   bool
}

// NewServer constructs the UI server backed by the scan engine.
func NewServer(engine *scanner.Engine) *Server {
	return &Server{Engine: engine}
}

// Start binds to 127.0.0.1:<port> (0 = ephemeral), opens the desktop window if requested, and serves.
func (s *Server) Start(addr string, openWindow bool) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	url := "http://" + ln.Addr().String()
	fmt.Printf("Diyojen Network Hile Tespit arayüzü başlatıldı: %s\n", url)

	if openWindow {
		go openDesktopWindow(url)
	}

	mux := http.NewServeMux()
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return err
	}

	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/scan/stream", s.handleScanStream)
	mux.HandleFunc("/api/report/latest", s.handleLatestReport)
	mux.HandleFunc("/api/report/html", s.handleReportHTML)
	mux.HandleFunc("/api/report/json", s.handleReportJSON)
	mux.HandleFunc("/api/report/discord", s.handleReportDiscord)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/rules/extract", s.handleExtractRule)
	mux.HandleFunc("/api/rules/custom", s.handleCustomRule)
	mux.HandleFunc("/api/policy", s.handlePolicy)

	return http.Serve(ln, mux)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	db, pol := s.Engine.Store.Snapshot()
	s.mu.RLock()
	hasReport := s.lastReport != nil
	scanning := s.scanning
	s.mu.RUnlock()

	writeJSON(w, map[string]any{
		"version":         "1.0.0",
		"target_mc":       db.TargetMC,
		"os":              runtime.GOOS + "/" + runtime.GOARCH,
		"builtin_rules":   len(db.Cheats) - len(s.Engine.Store.ListCustom()),
		"custom_rules":    len(s.Engine.Store.ListCustom()),
		"scanning":        scanning,
		"has_last_report": hasReport,
		"policy":          pol,
	})
}

func (s *Server) handleScanStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE desteklenmiyor", http.StatusInternalServerError)
		return
	}

	q := r.URL.Query()
	opts := scanner.DefaultScanOptions()
	opts.FullDisk = q.Get("full_disk") == "true"
	opts.IncludePhase2 = q.Get("phase2") != "false"
	opts.IncludePhase3 = q.Get("phase3") != "false"
	opts.IncludeBrowser = q.Get("browser") != "false"
	if extra := q.Get("extra_dir"); extra != "" {
		opts.ExtraDirs = []string{extra}
	}

	s.mu.Lock()
	if s.scanning {
		s.mu.Unlock()
		fmt.Fprintf(w, "event: error\ndata: {\"error\":\"Zaten aktif bir tarama sürüyor\"}\n\n")
		flusher.Flush()
		return
	}
	s.scanning = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.scanning = false
		s.mu.Unlock()
	}()

	ctx := r.Context()
	rep := s.Engine.Run(ctx, opts, func(ev scanner.ProgressEvent) {
		b, _ := json.Marshal(ev)
		fmt.Fprintf(w, "event: progress\ndata: %s\n\n", b)
		flusher.Flush()
	})

	s.mu.Lock()
	s.lastReport = rep
	s.mu.Unlock()

	rb, _ := json.Marshal(rep)
	fmt.Fprintf(w, "event: complete\ndata: %s\n\n", rb)
	flusher.Flush()
}

func (s *Server) handleLatestReport(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	rep := s.lastReport
	s.mu.RUnlock()
	if rep == nil {
		http.Error(w, "Henüz tarama yapılmadı", http.StatusNotFound)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleReportHTML(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	rep := s.lastReport
	s.mu.RUnlock()
	if rep == nil {
		http.Error(w, "Henüz tarama yapılmadı", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.html"`, rep.ScanID))
	_, _ = w.Write([]byte(report.ToHTML(rep)))
}

func (s *Server) handleReportJSON(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	rep := s.lastReport
	s.mu.RUnlock()
	if rep == nil {
		http.Error(w, "Henüz tarama yapılmadı", http.StatusNotFound)
		return
	}
	b, err := report.ToJSON(rep)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, rep.ScanID))
	_, _ = w.Write(b)
}

func (s *Server) handleReportDiscord(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST gerekli", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	rep := s.lastReport
	s.mu.RUnlock()
	if rep == nil {
		http.Error(w, "Henüz tarama yapılmadı", http.StatusBadRequest)
		return
	}
	var req struct {
		WebhookURL string `json:"webhook_url"`
		PlayerName string `json:"player_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := report.SendDiscordWebhook(req.WebhookURL, rep, req.PlayerName); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	db, _ := s.Engine.Store.Snapshot()
	writeJSON(w, map[string]any{
		"version":   db.Version,
		"target_mc": db.TargetMC,
		"cheats":    db.Cheats,
		"custom":    s.Engine.Store.ListCustom(),
	})
}

func (s *Server) handleExtractRule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST gerekli", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseMultipartForm(120 << 20); err != nil {
		http.Error(w, "Dosya okunamadı: "+err.Error(), http.StatusBadRequest)
		return
	}
	file, header, err := r.FormFile("jar")
	if err != nil {
		http.Error(w, "jar alanı eksik", http.StatusBadRequest)
		return
	}
	defer file.Close()

	raw, err := io.ReadAll(io.LimitReader(file, 120<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	customName := r.FormValue("name")
	desc := r.FormValue("description")

	sig, err := rules.ExtractRuleFromJAR(header.Filename, raw, customName, desc)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, sig)
}

func (s *Server) handleCustomRule(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var rule rules.CheatRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if rule.ID == "" || rule.Name == "" {
			http.Error(w, "Kural ID ve isim zorunludur", http.StatusBadRequest)
			return
		}
		if err := s.Engine.Store.AddCustomRule(rule); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "rule": rule})

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "id gerekli", http.StatusBadRequest)
			return
		}
		if err := s.Engine.Store.DeleteCustomRule(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, s.Engine.Store.Policy())
	case http.MethodPost:
		var p rules.ServerPolicy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.Engine.Store.SetPolicy(p); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "policy": p})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func openDesktopWindow(url string) {
	ctx := context.Background()
	switch runtime.GOOS {
	case "windows":
		// Try Edge or Chrome in clean frameless --app mode first for native desktop feel
		edgePaths := []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		}
		for _, p := range edgePaths {
			if cmd := exec.CommandContext(ctx, p, "--app="+url, "--window-size=1280,820"); cmd.Start() == nil {
				return
			}
		}
		_ = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.CommandContext(ctx, "open", url).Start()
	default:
		_ = exec.CommandContext(ctx, "xdg-open", url).Start()
	}
}
