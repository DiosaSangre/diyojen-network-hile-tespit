package rules

import (
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

//go:embed builtin_rules.json
var builtinRulesJSON []byte

// CheatRule defines structural, metadata, and hash signatures for a cheat or policy mod.
type CheatRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"` // "cheat" | "policy" | "custom"
	PolicyKey   string   `json:"policy_key,omitempty"`
	Severity    string   `json:"severity"` // "critical" | "high" | "warning" | "info"
	Score       int      `json:"score"`
	Description string   `json:"description"`
	ModIDs      []string `json:"mod_ids,omitempty"`
	Packages    []string `json:"packages,omitempty"`
	MixinFiles  []string `json:"mixin_files,omitempty"`
	Strings     []string `json:"strings,omitempty"`
	SHA256      []string `json:"sha256,omitempty"`
	Custom      bool     `json:"custom,omitempty"`
}

// ProtectedLegitMod defines popular legit mods that ghost clients often impersonate.
type ProtectedLegitMod struct {
	ModIDs           []string `json:"mod_ids"`
	Name             string   `json:"name"`
	ExpectedPackages []string `json:"expected_packages"`
}

// ExternalExeKeyword matches known cheat/autoclicker/injector executables in Prefetch/BAM/Browser.
type ExternalExeKeyword struct {
	Keyword  string `json:"keyword"`
	Label    string `json:"label"`
	Severity string `json:"severity"`
}

// Database holds all builtin + custom detection rules.
type Database struct {
	Version             string               `json:"version"`
	TargetMC            string               `json:"target_mc"`
	Cheats              []CheatRule          `json:"cheats"`
	ProtectedLegitMods  []ProtectedLegitMod  `json:"protected_legit_mods"`
	CheatConfigDirs     []string             `json:"cheat_config_dirs"`
	ExternalExeKeywords []ExternalExeKeyword `json:"external_exe_keywords"`
	CheatDomains        []string             `json:"cheat_domains"`
}

// ServerPolicy allows staff to toggle server-dependent utility mods between "ban", "warn", and "allow".
type ServerPolicy struct {
	Freecam           string `json:"freecam"`            // "ban" | "warn" | "allow"
	CrystalOptimizer  string `json:"crystal_optimizer"`  // "ban" | "warn" | "allow"
	SeedCracker       string `json:"seedcracker"`        // "ban" | "warn" | "allow"
	LitematicaPrinter string `json:"litematica_printer"` // "ban" | "warn" | "allow"
	HealthIndicator   string `json:"health_indicator"`   // "ban" | "warn" | "allow"
	Minimap           string `json:"minimap"`            // "ban" | "warn" | "allow"
	OnlineModrinth    bool   `json:"online_modrinth"`    // optional SHA-1 Modrinth verification
}

// DefaultPolicy returns sensible defaults for competitive Minecraft 1.21.11 servers.
func DefaultPolicy() ServerPolicy {
	return ServerPolicy{
		Freecam:           "warn",
		CrystalOptimizer:  "warn",
		SeedCracker:       "ban",
		LitematicaPrinter: "warn",
		HealthIndicator:   "allow",
		Minimap:           "allow",
		OnlineModrinth:    false, // offline-first by default; user can enable 1-click Modrinth check
	}
}

// ActionFor returns "ban", "warn", or "allow" for a policy key.
func (p ServerPolicy) ActionFor(key string) string {
	switch key {
	case "freecam":
		return normalizePolicy(p.Freecam)
	case "crystal_optimizer":
		return normalizePolicy(p.CrystalOptimizer)
	case "seedcracker":
		return normalizePolicy(p.SeedCracker)
	case "litematica_printer":
		return normalizePolicy(p.LitematicaPrinter)
	case "health_indicator":
		return normalizePolicy(p.HealthIndicator)
	case "minimap":
		return normalizePolicy(p.Minimap)
	default:
		return "warn"
	}
}

func normalizePolicy(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "ban", "yasak":
		return "ban"
	case "allow", "serbest":
		return "allow"
	default:
		return "warn"
	}
}

// Store manages the active rule database and persistent custom_rules.json file.
type Store struct {
	mu         sync.RWMutex
	builtin    Database
	custom     []CheatRule
	customPath string
	policy     ServerPolicy
	policyPath string
}

// NewStore loads builtin rules plus any custom rules saved beside the binary or config dir.
func NewStore(dataDir string) (*Store, error) {
	var db Database
	if err := json.Unmarshal(builtinRulesJSON, &db); err != nil {
		return nil, err
	}

	if dataDir == "" {
		cfgDir, err := os.UserConfigDir()
		if err != nil {
			cfgDir = "."
		}
		dataDir = filepath.Join(cfgDir, "DiyojenNetworkHileTespit")
	}

	s := &Store{
		builtin:    db,
		customPath: filepath.Join(dataDir, "custom_rules.json"),
		policyPath: filepath.Join(dataDir, "server_policy.json"),
		policy:     DefaultPolicy(),
	}

	_ = s.loadCustom()
	_ = s.loadPolicy()
	return s, nil
}

func (s *Store) loadCustom() error {
	b, err := os.ReadFile(s.customPath)
	if err != nil {
		return err
	}
	var rules []CheatRule
	if err := json.Unmarshal(b, &rules); err != nil {
		return err
	}
	for i := range rules {
		rules[i].Custom = true
	}
	s.custom = rules
	return nil
}

func (s *Store) loadPolicy() error {
	b, err := os.ReadFile(s.policyPath)
	if err != nil {
		return err
	}
	var p ServerPolicy
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	s.policy = p
	return nil
}

// Snapshot returns a combined copy of builtin + custom rules safe for concurrent scanning.
func (s *Store) Snapshot() (Database, ServerPolicy) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	combined := s.builtin
	combined.Cheats = make([]CheatRule, 0, len(s.builtin.Cheats)+len(s.custom))
	combined.Cheats = append(combined.Cheats, s.builtin.Cheats...)
	combined.Cheats = append(combined.Cheats, s.custom...)
	return combined, s.policy
}

// ListCustom returns only user-added custom rules.
func (s *Store) ListCustom() []CheatRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CheatRule, len(s.custom))
	copy(out, s.custom)
	return out
}

// AddCustomRule adds or updates a custom cheat rule and persists it to disk.
func (s *Store) AddCustomRule(rule CheatRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rule.Custom = true
	if rule.Category == "" {
		rule.Category = "cheat"
	}
	if rule.Severity == "" {
		rule.Severity = "critical"
	}
	if rule.Score <= 0 {
		rule.Score = 100
	}

	updated := false
	for i := range s.custom {
		if s.custom[i].ID == rule.ID {
			s.custom[i] = rule
			updated = true
			break
		}
	}
	if !updated {
		s.custom = append(s.custom, rule)
	}

	return s.saveCustomLocked()
}

// DeleteCustomRule removes a custom rule by ID.
func (s *Store) DeleteCustomRule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	filtered := s.custom[:0]
	for _, r := range s.custom {
		if r.ID != id {
			filtered = append(filtered, r)
		}
	}
	s.custom = filtered
	return s.saveCustomLocked()
}

func (s *Store) saveCustomLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.customPath), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.custom, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.customPath, b, 0o644)
}

// SetPolicy updates and persists the server policy.
func (s *Store) SetPolicy(p ServerPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy = p
	if err := os.MkdirAll(filepath.Dir(s.policyPath), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.policyPath, b, 0o644)
}

// Policy returns the active ServerPolicy.
func (s *Store) Policy() ServerPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy
}

// LookupProtectedMod checks if a mod ID belongs to a widely impersonated legit mod.
func (db *Database) LookupProtectedMod(modID string) *ProtectedLegitMod {
	lower := strings.ToLower(strings.TrimSpace(modID))
	for i := range db.ProtectedLegitMods {
		for _, id := range db.ProtectedLegitMods[i].ModIDs {
			if id == lower {
				return &db.ProtectedLegitMods[i]
			}
		}
	}
	return nil
}
