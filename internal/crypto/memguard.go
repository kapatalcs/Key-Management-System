package crypto

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dbghelp           = windows.NewLazySystemDLL("dbghelp.dll")
	procMiniDumpWrite = dbghelp.NewProc("MiniDumpWriteDump")
)

const miniDumpWithFullMemory = 0x00000002

// SecureZero overwrites the slice with zeroes and calls runtime.KeepAlive
// to prevent compiler dead-store elimination.
func SecureZero(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// LockMemory pins the slice's underlying memory pages in physical RAM via VirtualLock
// to prevent the OS from paging sensitive key material to swap/pagefile.
func LockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	addr := uintptr(unsafe.Pointer(&b[0]))
	return windows.VirtualLock(addr, uintptr(len(b)))

}

// UnlockMemory securely zeroes the slice and unpins its memory pages from physical RAM.
func UnlockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	SecureZero(b)
	addr := uintptr(unsafe.Pointer(&b[0]))
	return windows.VirtualUnlock(addr, uintptr(len(b)))
}

// ContainsSecretInMemory scans a raw memory buffer or dump for any trace of the target secret.
func ContainsSecretInMemory(memoryBuffer, secret []byte) bool {
	if len(secret) == 0 || len(memoryBuffer) < len(secret) {
		return false
	}
	return bytes.Contains(memoryBuffer, secret)
}

// DumpCurrentProcessMemory writes a full memory dump (.dmp) of the running process
// to destPath using Windows MiniDumpWriteDump (equivalent to Linux gcore).
func DumpCurrentProcessMemory(destPath string) error {
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	r1, _, lastErr := procMiniDumpWrite.Call(
		uintptr(windows.CurrentProcess()),
		uintptr(windows.GetCurrentProcessId()),
		f.Fd(),
		uintptr(miniDumpWithFullMemory),
		0, 0, 0,
	)
	if r1 == 0 {
		return fmt.Errorf("MiniDumpWriteDump failed: %w", lastErr)
	}
	return nil
}
