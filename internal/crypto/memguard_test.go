package crypto

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRealProcessMemoryDumpBeforeAndAfterZero(t *testing.T) {
	dir := t.TempDir()
	unsealedDumpPath := filepath.Join(dir, "unsealed.dmp")
	sealedDumpPath := filepath.Join(dir, "sealed.dmp")

	keyInRAM, err := GenerateKey()

	if err != nil {
		t.Fatal(err)
	}
	maskedRef := make([]byte, KeySize)
	for i := 0; i < KeySize; i++ {
		maskedRef[i] = keyInRAM[i] ^ 0xAA
	}

	if err := LockMemory(keyInRAM); err != nil {
		t.Fatalf("LockMemory failed: %v", err)
	}
	if err := DumpCurrentProcessMemory(unsealedDumpPath); err != nil {
		t.Fatalf("1st memory dump failed: %v", err)
	}

	if err := UnlockMemory(keyInRAM); err != nil {
		t.Fatalf("UnlockMemory failed: %v", err)
	}
	if err := DumpCurrentProcessMemory(sealedDumpPath); err != nil {
		t.Fatalf("2nd memory dump failed: %v", err)
	}
	expectedKey := make([]byte, KeySize)
	for i := 0; i < KeySize; i++ {
		expectedKey[i] = maskedRef[i] ^ 0xAA
	}

	unsealedDumpBytes, err := os.ReadFile(unsealedDumpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !ContainsSecretInMemory(unsealedDumpBytes, expectedKey) {
		t.Fatal("expected Master Key to be present in unsealed.dmp while active")
	}
	sealedDumpBytes, err := os.ReadFile(sealedDumpPath)
	if err != nil {
		t.Fatal(err)
	}
	if ContainsSecretInMemory(sealedDumpBytes, expectedKey) {
		t.Fatal("SECURITY LEAK: Master Key still found in sealed.dmp after UnlockMemory")
	}
}
