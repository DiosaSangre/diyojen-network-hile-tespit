package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// ModrinthVerification holds the result of an optional online Modrinth hash lookup.
type ModrinthVerification struct {
	Checked     bool   `json:"checked"`
	Verified    bool   `json:"verified"`
	ProjectID   string `json:"project_id,omitempty"`
	VersionName string `json:"version_name,omitempty"`
	VersionNum  string `json:"version_number,omitempty"`
}

// ModrinthClient performs optional, read-only SHA-1 hash verification against api.modrinth.com.
type ModrinthClient struct {
	client *http.Client
	mu     sync.RWMutex
	cache  map[string]ModrinthVerification
}

// NewModrinthClient creates a cached Modrinth API verifier with a short timeout.
func NewModrinthClient() *ModrinthClient {
	return &ModrinthClient{
		client: &http.Client{Timeout: 3 * time.Second},
		cache:  make(map[string]ModrinthVerification),
	}
}

// VerifySHA1 queries Modrinth for an exact file SHA-1 match.
// If offline or timed out, it returns Checked=false gracefully without blocking scans.
func (m *ModrinthClient) VerifySHA1(ctx context.Context, sha1Hex string) ModrinthVerification {
	if m == nil || sha1Hex == "" {
		return ModrinthVerification{}
	}

	m.mu.RLock()
	if cached, ok := m.cache[sha1Hex]; ok {
		m.mu.RUnlock()
		return cached
	}
	m.mu.RUnlock()

	url := fmt.Sprintf("https://api.modrinth.com/v2/version_file/%s?algorithm=sha1", sha1Hex)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ModrinthVerification{}
	}
	req.Header.Set("User-Agent", "DiyojenNetwork-HileTespit/1.0 (open-source minecraft screenshare scanner)")

	resp, err := m.client.Do(req)
	if err != nil {
		return ModrinthVerification{}
	}
	defer resp.Body.Close()

	res := ModrinthVerification{Checked: true}
	if resp.StatusCode == http.StatusOK {
		var payload struct {
			ProjectID     string `json:"project_id"`
			Name          string `json:"name"`
			VersionNumber string `json:"version_number"`
		}
		if json.NewDecoder(resp.Body).Decode(&payload) == nil && payload.ProjectID != "" {
			res.Verified = true
			res.ProjectID = payload.ProjectID
			res.VersionName = payload.Name
			res.VersionNum = payload.VersionNumber
		}
	}

	m.mu.Lock()
	m.cache[sha1Hex] = res
	m.mu.Unlock()
	return res
}
