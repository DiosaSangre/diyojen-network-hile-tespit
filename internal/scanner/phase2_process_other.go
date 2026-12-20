//go:build !windows && !linux

package scanner

import "github.com/jarsentinel/jarsentinel/internal/rules"

func scanActiveJavaProcesses(_ *rules.Database) ([]JavaProcessInfo, string) {
	return nil, "Bu işletim sisteminde canlı JVM süreç taraması devre dışı"
}
