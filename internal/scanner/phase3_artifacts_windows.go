//go:build windows

package scanner

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

var (
	modAdvapi32       = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegEnumKeyExW = modAdvapi32.NewProc("RegEnumKeyExW")
	procRegEnumValW   = modAdvapi32.NewProc("RegEnumValueW")
	procRegCloseKey   = modAdvapi32.NewProc("RegCloseKey")
)

const (
	hkeyLocalMachine = 0x80000002
	keyRead          = 0x20019
	regBinary        = 3
)

func scanSystemArtifacts(db *rules.Database) (hits []ArtifactHit, pfStatus, bamStatus, recStatus string) {
	// 1. Windows Prefetch (C:\Windows\Prefetch)
	pfHits, pfSt := scanWindowsPrefetch(db)
	hits = append(hits, pfHits...)
	pfStatus = pfSt

	// 2. Windows BAM Registry (HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings)
	bamHits, bamSt := scanWindowsBAM(db)
	hits = append(hits, bamHits...)
	bamStatus = bamSt

	// 3. Recycle Bin ($I* metadata files)
	recHits, recSt := scanWindowsRecycleBin(db)
	hits = append(hits, recHits...)
	recStatus = recSt

	// 4. Recent Shortcuts (%APPDATA%\Microsoft\Windows\Recent)
	recentHits := scanWindowsRecent(db)
	hits = append(hits, recentHits...)

	return hits, pfStatus, bamStatus, recStatus
}

func scanWindowsPrefetch(db *rules.Database) ([]ArtifactHit, string) {
	pfDir := `C:\Windows\Prefetch`
	entries, err := os.ReadDir(pfDir)
	if err != nil {
		return nil, "Prefetch klasörü okunamadı (Yönetici izni gerektirir)"
	}

	var hits []ArtifactHit
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".pf") {
			continue
		}
		lower := strings.ToLower(e.Name())
		info, _ := e.Info()
		var ts time.Time
		if info != nil {
			ts = info.ModTime()
		}

		for _, kw := range db.ExternalExeKeywords {
			if strings.Contains(lower, kw.Keyword) {
				hits = append(hits, ArtifactHit{
					Source:    "Prefetch",
					Name:      e.Name(),
					Path:      filepath.Join(pfDir, e.Name()),
					Timestamp: ts,
					Severity:  kw.Severity,
					Reason:    fmt.Sprintf("Prefetch kaydı: '%s' aracı bu bilgisayarda çalıştırılmış (son çalışma: %s).", kw.Label, ts.Format("02.01.2006 15:04:05")),
				})
				break
			}
		}
	}
	return hits, fmt.Sprintf("%d Prefetch (.pf) kaydı başarıyla tarandı", len(entries))
}

func scanWindowsBAM(db *rules.Database) ([]ArtifactHit, string) {
	basePath := `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings`
	basePtr, err := syscall.UTF16PtrFromString(basePath)
	if err != nil {
		return nil, "BAM yolu oluşturulamadı"
	}

	var rootKey syscall.Handle
	r1, _, _ := procRegOpenKeyExW.Call(
		uintptr(hkeyLocalMachine),
		uintptr(unsafe.Pointer(basePtr)),
		0,
		uintptr(keyRead),
		uintptr(unsafe.Pointer(&rootKey)),
	)
	if r1 != 0 {
		return nil, "BAM kayıt defteri okunamadı (Yönetici izni gerektirir)"
	}
	defer procRegCloseKey.Call(uintptr(rootKey))

	var hits []ArtifactHit
	sidsScanned := 0

	for idx := uint32(0); ; idx++ {
		var nameBuf [256]uint16
		nameLen := uint32(len(nameBuf))
		ret, _, _ := procRegEnumKeyExW.Call(
			uintptr(rootKey),
			uintptr(idx),
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
			0, 0, 0, 0,
		)
		if ret != 0 {
			break
		}
		sid := syscall.UTF16ToString(nameBuf[:nameLen])
		sidsScanned++

		subPtr, _ := syscall.UTF16PtrFromString(sid)
		var subKey syscall.Handle
		if rSub, _, _ := procRegOpenKeyExW.Call(uintptr(rootKey), uintptr(unsafe.Pointer(subPtr)), 0, uintptr(keyRead), uintptr(unsafe.Pointer(&subKey))); rSub != 0 {
			continue
		}

		for vIdx := uint32(0); ; vIdx++ {
			var valNameBuf [1024]uint16
			valNameLen := uint32(len(valNameBuf))
			var valType uint32
			var dataBuf [64]byte
			dataLen := uint32(len(dataBuf))

			vRet, _, _ := procRegEnumValW.Call(
				uintptr(subKey),
				uintptr(vIdx),
				uintptr(unsafe.Pointer(&valNameBuf[0])),
				uintptr(unsafe.Pointer(&valNameLen)),
				0,
				uintptr(unsafe.Pointer(&valType)),
				uintptr(unsafe.Pointer(&dataBuf[0])),
				uintptr(unsafe.Pointer(&dataLen)),
			)
			if vRet != 0 {
				break
			}
			exePath := syscall.UTF16ToString(valNameBuf[:valNameLen])
			lower := strings.ToLower(exePath)

			var ts time.Time
			if valType == regBinary && dataLen >= 8 {
				ft := int64(binary.LittleEndian.Uint64(dataBuf[0:8]))
				ts = windowsFiletimeToTime(ft)
			}

			for _, kw := range db.ExternalExeKeywords {
				if strings.Contains(lower, kw.Keyword) {
					hits = append(hits, ArtifactHit{
						Source:    "BAM",
						Name:      filepath.Base(exePath),
						Path:      exePath,
						Timestamp: ts,
						Severity:  kw.Severity,
						Reason:    fmt.Sprintf("Windows BAM çalışma kaydı: '%s' çalıştırılmış (%s).", kw.Label, ts.Format("02.01.2006 15:04:05")),
					})
					break
				}
			}
		}

		procRegCloseKey.Call(uintptr(subKey))
	}

	return hits, fmt.Sprintf("%d kullanıcı SID'i için Windows BAM geçmişi tarandı", sidsScanned)
}

func scanWindowsRecycleBin(db *rules.Database) ([]ArtifactHit, string) {
	var hits []ArtifactHit
	checked := 0

	for c := 'C'; c <= 'Z'; c++ {
		binRoot := fmt.Sprintf(`%c:\$Recycle.Bin`, c)
		sids, err := os.ReadDir(binRoot)
		if err != nil {
			continue
		}
		for _, sidEntry := range sids {
			if !sidEntry.IsDir() {
				continue
			}
			sidDir := filepath.Join(binRoot, sidEntry.Name())
			files, err := os.ReadDir(sidDir)
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasPrefix(f.Name(), "$I") {
					continue
				}
				checked++
				raw, err := os.ReadFile(filepath.Join(sidDir, f.Name()))
				if err != nil || len(raw) < 28 {
					continue
				}
				origPath, delTime := parseRecycleBinMeta(raw)
				if origPath == "" {
					continue
				}
				lower := strings.ToLower(origPath)
				if strings.HasSuffix(lower, ".jar") {
					hits = append(hits, ArtifactHit{
						Source:    "RecycleBin",
						Name:      filepath.Base(origPath),
						Path:      origPath,
						Timestamp: delTime,
						Severity:  "high",
						Reason:    fmt.Sprintf("Geri Dönüşüm Kutusu'nda silinmiş JAR bulundu! Orijinal yol: %s (Silinme: %s)", origPath, delTime.Format("02.01.2006 15:04:05")),
					})
					continue
				}
				for _, kw := range db.ExternalExeKeywords {
					if strings.Contains(lower, kw.Keyword) {
						hits = append(hits, ArtifactHit{
							Source:    "RecycleBin",
							Name:      filepath.Base(origPath),
							Path:      origPath,
							Timestamp: delTime,
							Severity:  kw.Severity,
							Reason:    fmt.Sprintf("Geri Dönüşüm Kutusu'nda silinmiş hile/araç (%s) bulundu: %s", kw.Label, origPath),
						})
						break
					}
				}
			}
		}
	}

	return hits, fmt.Sprintf("Geri Dönüşüm Kutusu'nda %d silinmiş dosya kaydı incelendi", checked)
}

func parseRecycleBinMeta(raw []byte) (string, time.Time) {
	if len(raw) < 28 {
		return "", time.Time{}
	}
	ver := binary.LittleEndian.Uint64(raw[0:8])
	ft := int64(binary.LittleEndian.Uint64(raw[16:24]))
	delTime := windowsFiletimeToTime(ft)

	switch ver {
	case 1:
		// Vista / Win7 / Win8: fixed UTF-16LE path starting at offset 24
		pathBytes := raw[24:]
		s := decodeUTF16LE(pathBytes)
		if idx := strings.IndexByte(s, 0); idx >= 0 {
			s = s[:idx]
		}
		return s, delTime
	case 2:
		// Win10 / Win11: uint32 char count at offset 24, UTF-16LE path at offset 28
		charCount := int(binary.LittleEndian.Uint32(raw[24:28]))
		byteLen := charCount * 2
		if charCount <= 0 || 28+byteLen > len(raw) {
			byteLen = len(raw) - 28
		}
		s := decodeUTF16LE(raw[28 : 28+byteLen])
		if idx := strings.IndexByte(s, 0); idx >= 0 {
			s = s[:idx]
		}
		return s, delTime
	default:
		return "", delTime
	}
}

func scanWindowsRecent(db *rules.Database) []ArtifactHit {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return nil
	}
	recentDir := filepath.Join(appData, "Microsoft", "Windows", "Recent")
	entries, err := os.ReadDir(recentDir)
	if err != nil {
		return nil
	}

	var hits []ArtifactHit
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		info, _ := e.Info()
		var ts time.Time
		if info != nil {
			ts = info.ModTime()
		}
		if strings.Contains(lower, ".jar") {
			hits = append(hits, ArtifactHit{
				Source:    "Recent",
				Name:      e.Name(),
				Path:      filepath.Join(recentDir, e.Name()),
				Timestamp: ts,
				Severity:  "warning",
				Reason:    fmt.Sprintf("Son Kullanılanlar (Recent) klasöründe JAR kısayolu bulundu: %s", e.Name()),
			})
			continue
		}
		for _, kw := range db.ExternalExeKeywords {
			if strings.Contains(lower, kw.Keyword) {
				hits = append(hits, ArtifactHit{
					Source:    "Recent",
					Name:      e.Name(),
					Path:      filepath.Join(recentDir, e.Name()),
					Timestamp: ts,
					Severity:  kw.Severity,
					Reason:    fmt.Sprintf("Son Kullanılanlar (Recent) klasöründe '%s' izi bulundu.", kw.Label),
				})
				break
			}
		}
	}
	return hits
}

func isRunningAsAdmin() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}
