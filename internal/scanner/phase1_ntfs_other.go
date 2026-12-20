//go:build !windows

package scanner

import "github.com/jarsentinel/jarsentinel/internal/rules"

func scanNTFSUSNJournal(_ *rules.Database) ([]USNEvent, string) {
	return nil, "NTFS USN Journal yalnızca Windows ortamında aktiftir (Linux/macOS paralel dosya sistemi taraması kullanıldı)"
}
