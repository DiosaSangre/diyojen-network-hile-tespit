//go:build windows

package scanner

import (
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/jarsentinel/jarsentinel/internal/rules"
)

var (
	modKernel32               = syscall.NewLazyDLL("kernel32.dll")
	modNtdll                  = syscall.NewLazyDLL("ntdll.dll")
	modPsapi                  = syscall.NewLazyDLL("psapi.dll")
	procReadProcessMemory     = modKernel32.NewProc("ReadProcessMemory")
	procNtQueryInfoProcess    = modNtdll.NewProc("NtQueryInformationProcess")
	procEnumProcessModulesEx  = modPsapi.NewProc("EnumProcessModulesEx")
	procGetModuleFileNameExW  = modPsapi.NewProc("GetModuleFileNameExW")
)

const (
	processQueryInformation = 0x0400
	processVMRead           = 0x0010
	listModulesAll          = 0x03
)

type processBasicInformation struct {
	Reserved1       uintptr
	PebBaseAddress  uintptr
	Reserved2       [2]uintptr
	UniqueProcessID uintptr
	Reserved3       uintptr
}

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	_             uint32 // padding on amd64
	Buffer        uintptr
}

func scanActiveJavaProcesses(db *rules.Database) ([]JavaProcessInfo, string) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, "Windows süreç listesi okunamadı: " + err.Error()
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := syscall.Process32First(snap, &entry); err != nil {
		return nil, "İlk süreç okunamadı: " + err.Error()
	}

	var procs []JavaProcessInfo
	for {
		exeName := syscall.UTF16ToString(entry.ExeFile[:])
		lower := strings.ToLower(exeName)
		if lower == "javaw.exe" || lower == "java.exe" {
			p := inspectWindowsJavaProcess(entry.ProcessID, exeName, db)
			procs = append(procs, p)
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	if len(procs) == 0 {
		return nil, "Aktif çalışan Minecraft / Java süreci (javaw.exe) bulunamadı"
	}
	return procs, fmt.Sprintf("%d aktif Java/Minecraft süreci (komut satırı & yüklü DLL'ler) incelendi", len(procs))
}

func inspectWindowsJavaProcess(pid uint32, exeName string, db *rules.Database) JavaProcessInfo {
	info := JavaProcessInfo{
		PID:  pid,
		Name: exeName,
	}

	h, err := syscall.OpenProcess(processQueryInformation|processVMRead, false, pid)
	if err != nil {
		// Fallback to limited query if VM_READ denied
		h2, err2 := syscall.OpenProcess(0x1000, false, pid) // PROCESS_QUERY_LIMITED_INFORMATION
		if err2 != nil {
			return info
		}
		defer syscall.CloseHandle(h2)
		var ct, et, kt, ut syscall.Filetime
		if syscall.GetProcessTimes(h2, &ct, &et, &kt, &ut) == nil {
			info.StartTime = time.Unix(0, ct.Nanoseconds())
		}
		return info
	}
	defer syscall.CloseHandle(h)

	// 1. Exact process creation time
	var ct, et, kt, ut syscall.Filetime
	if syscall.GetProcessTimes(h, &ct, &et, &kt, &ut) == nil {
		info.StartTime = time.Unix(0, ct.Nanoseconds())
	}

	// 2. Read full command line directly from remote PEB (x64)
	if cmdLine := readRemoteCommandLine(h); cmdLine != "" {
		info.CommandLine = cmdLine
		parseJVMCommandLine(&info, splitWindowsCommandLine(cmdLine))
	}

	// 3. Enumerate all loaded DLL modules via EnumProcessModulesEx
	modules := listProcessModules(h)
	info.LoadedModuleCount = len(modules)
	for _, m := range modules {
		if sm := inspectLoadedModulePath(m, db); sm != nil {
			info.SuspiciousModules = append(info.SuspiciousModules, *sm)
		}
	}

	return info
}

func readRemoteCommandLine(h syscall.Handle) string {
	var pbi processBasicInformation
	var retLen uint32
	r1, _, _ := procNtQueryInfoProcess.Call(
		uintptr(h),
		0, // ProcessBasicInformation
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 != 0 || pbi.PebBaseAddress == 0 {
		return ""
	}

	// On 64-bit Windows: PEB + 0x20 = ProcessParameters pointer
	var procParamsPtr uintptr
	if !readProcessMemory(h, pbi.PebBaseAddress+0x20, unsafe.Pointer(&procParamsPtr), unsafe.Sizeof(procParamsPtr)) || procParamsPtr == 0 {
		return ""
	}

	// RTL_USER_PROCESS_PARAMETERS + 0x70 = CommandLine (UNICODE_STRING) on x64
	var cmdUS unicodeString
	if !readProcessMemory(h, procParamsPtr+0x70, unsafe.Pointer(&cmdUS), unsafe.Sizeof(cmdUS)) {
		return ""
	}
	if cmdUS.Length == 0 || cmdUS.Length > 32768 || cmdUS.Buffer == 0 {
		return ""
	}

	buf := make([]byte, cmdUS.Length)
	if !readProcessMemory(h, cmdUS.Buffer, unsafe.Pointer(&buf[0]), uintptr(len(buf))) {
		return ""
	}

	u16 := make([]uint16, len(buf)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(buf[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

func readProcessMemory(h syscall.Handle, addr uintptr, dst unsafe.Pointer, size uintptr) bool {
	var read uintptr
	r1, _, _ := procReadProcessMemory.Call(
		uintptr(h),
		addr,
		uintptr(dst),
		size,
		uintptr(unsafe.Pointer(&read)),
	)
	return r1 != 0 && read > 0
}

func listProcessModules(h syscall.Handle) []string {
	mods := make([]uintptr, 512)
	var needed uint32
	r1, _, _ := procEnumProcessModulesEx.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&mods[0])),
		uintptr(len(mods)*int(unsafe.Sizeof(uintptr(0)))),
		uintptr(unsafe.Pointer(&needed)),
		listModulesAll,
	)
	if r1 == 0 {
		return nil
	}

	count := int(needed) / int(unsafe.Sizeof(uintptr(0)))
	if count > len(mods) {
		count = len(mods)
	}

	out := make([]string, 0, count)
	var pathBuf [1024]uint16
	for i := 0; i < count; i++ {
		n, _, _ := procGetModuleFileNameExW.Call(
			uintptr(h),
			mods[i],
			uintptr(unsafe.Pointer(&pathBuf[0])),
			uintptr(len(pathBuf)),
		)
		if n > 0 {
			out = append(out, syscall.UTF16ToString(pathBuf[:n]))
		}
	}
	return out
}
