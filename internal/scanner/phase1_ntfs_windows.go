//go:build windows

package scanner

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

const (
	fsctlQueryUSNJournal = 0x000900f4
	fsctlReadUSNJournal  = 0x000900bb

	usnReasonFileDelete    = 0x00000200
	usnReasonRenameOldName = 0x00001000
	usnReasonRenameNewName = 0x00002000
)

type usnJournalDataV0 struct {
	UsnJournalID    uint64
	FirstUsn        int64
	NextUsn         int64
	LowestValidUsn  int64
	MaxUsn          int64
	MaximumSize     uint64
	AllocationDelta uint64
}

type readUSNJournalDataV0 struct {
	StartUsn          int64
	ReasonMask        uint32
	ReturnOnlyOnClose uint32
	Timeout           uint64
	BytesToWaitFor    uint64
	UsnJournalID      uint64
}

func scanNTFSUSNJournal(db *rules.Database) ([]USNEvent, string) {
	var events []USNEvent
	drivesScanned := 0
	cutoff := time.Now().Add(-24 * time.Hour)

	for c := 'C'; c <= 'Z'; c++ {
		drive := fmt.Sprintf("%c:", c)
		if _, err := os.Stat(drive + `\`); err != nil {
			continue
		}
		volPath, err := syscall.UTF16PtrFromString(`\\.\` + drive)
		if err != nil {
			continue
		}
		h, err := syscall.CreateFile(
			volPath,
			syscall.GENERIC_READ,
			syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
			nil,
			syscall.OPEN_EXISTING,
			0,
			0,
		)
		if err != nil {
			continue
		}
		drivesScanned++

		var jdata usnJournalDataV0
		var bytesReturned uint32
		err = syscall.DeviceIoControl(
			h,
			fsctlQueryUSNJournal,
			nil,
			0,
			(*byte)(unsafe.Pointer(&jdata)),
			uint32(unsafe.Sizeof(jdata)),
			&bytesReturned,
			nil,
		)
		if err != nil {
			syscall.CloseHandle(h)
			continue
		}

		// Read recent window of USN records (tail of journal for speed — max ~64MB walk)
		startUsn := jdata.NextUsn - 64*1024*1024
		if startUsn < jdata.FirstUsn {
			startUsn = jdata.FirstUsn
		}

		buf := make([]byte, 64*1024)
		reasonMask := uint32(usnReasonFileDelete | usnReasonRenameOldName | usnReasonRenameNewName)

		for iterations := 0; iterations < 400; iterations++ {
			req := readUSNJournalDataV0{
				StartUsn:     startUsn,
				ReasonMask:   reasonMask,
				UsnJournalID: jdata.UsnJournalID,
			}
			var got uint32
			err = syscall.DeviceIoControl(
				h,
				fsctlReadUSNJournal,
				(*byte)(unsafe.Pointer(&req)),
				uint32(unsafe.Sizeof(req)),
				&buf[0],
				uint32(len(buf)),
				&got,
				nil,
			)
			if err != nil || got <= 8 {
				break
			}

			nextUsn := int64(binary.LittleEndian.Uint64(buf[0:8]))
			if nextUsn <= startUsn {
				break
			}
			startUsn = nextUsn

			offset := uint32(8)
			for offset+60 <= got {
				recLen := binary.LittleEndian.Uint32(buf[offset : offset+4])
				if recLen < 60 || offset+recLen > got {
					break
				}
				majorVer := binary.LittleEndian.Uint16(buf[offset+4 : offset+6])
				if majorVer == 2 {
					ft := int64(binary.LittleEndian.Uint64(buf[offset+32 : offset+40]))
					reason := binary.LittleEndian.Uint32(buf[offset+40 : offset+44])
					nameLen := binary.LittleEndian.Uint16(buf[offset+56 : offset+58])
					nameOff := binary.LittleEndian.Uint16(buf[offset+58 : offset+60])

					ts := windowsFiletimeToTime(ft)
					if ts.After(cutoff) && uint32(nameOff)+uint32(nameLen) <= recLen {
						nameBytes := buf[offset+uint32(nameOff) : offset+uint32(nameOff)+uint32(nameLen)]
						fileName := decodeUTF16LE(nameBytes)
						if ev, ok := classifyUSNRecord(drive, fileName, reason, ts, db); ok {
							events = append(events, ev)
						}
					}
				}
				offset += recLen
			}

			if len(events) >= 200 {
				break
			}
		}

		syscall.CloseHandle(h)
	}

	if drivesScanned == 0 {
		return nil, "Yönetici izni yok — NTFS USN Journal atlandı (Silinen dosya geçmişi için Yönetici olarak çalıştırın)"
	}
	return events, fmt.Sprintf("%d NTFS sürücüsünde son 24 saatlik USN Journal başarıyla tarandı", drivesScanned)
}

func classifyUSNRecord(drive, fileName string, reason uint32, ts time.Time, db *rules.Database) (USNEvent, bool) {
	lower := strings.ToLower(fileName)
	action := "RENAMED"
	if reason&usnReasonFileDelete != 0 {
		action = "DELETED"
	} else if reason&usnReasonRenameOldName != 0 {
		action = "RENAMED_OLD"
	} else if reason&usnReasonRenameNewName != 0 {
		action = "RENAMED_NEW"
	}

	// Any deleted or renamed .jar in last 24h is highly relevant in screensharing!
	if strings.HasSuffix(lower, ".jar") {
		sev := "warning"
		if action == "DELETED" {
			sev = "high"
		}
		return USNEvent{
			Drive:     drive,
			FileName:  fileName,
			Action:    action,
			Timestamp: ts,
			Severity:  sev,
			Reason:    fmt.Sprintf("Son 24 saatte JAR dosyası %s: '%s'", actionLabelTR(action), fileName),
		}, true
	}

	// Also match known cheat executables/DLLs deleted or renamed!
	if strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".dll") || strings.HasSuffix(lower, ".zip") {
		for _, kw := range db.ExternalExeKeywords {
			if strings.Contains(lower, kw.Keyword) {
				return USNEvent{
					Drive:     drive,
					FileName:  fileName,
					Action:    action,
					Timestamp: ts,
					Severity:  kw.Severity,
					Reason:    fmt.Sprintf("Bilinen araç/hile dosyası (%s) son 24 saatte %s: '%s'", kw.Label, actionLabelTR(action), fileName),
				}, true
			}
		}
	}

	return USNEvent{}, false
}

func actionLabelTR(action string) string {
	switch action {
	case "DELETED":
		return "SİLİNDİ"
	case "RENAMED_OLD":
		return "YENİDEN ADLANDIRILDI (Eski Ad)"
	case "RENAMED_NEW":
		return "YENİDEN ADLANDIRILDI (Yeni Ad)"
	default:
		return action
	}
}

func windowsFiletimeToTime(ft int64) time.Time {
	if ft <= 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000
	nsec := (ft - epochDiff) * 100
	return time.Unix(0, nsec)
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}
