package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"kms/internal/crypto"
)

func newTestKeyring(t *testing.T) *crypto.Keyring {
	t.Helper()
	kr, err := crypto.NewKeyring()
	if err != nil {
		t.Fatalf("failed to create keyring: %v", err)
	}
	return kr
}

func TestBarrierPutGetRoundTrip(t *testing.T) {
	mem := NewMemBackend()
	kr := newTestKeyring(t)
	barrier := NewSecurityBarrier(mem, kr)

	path := "secret/app/db_password"
	plaintext := []byte("postgres-super-secret-password-12345")

	if err := barrier.Put(path, plaintext); err != nil {
		t.Fatalf("barrier put failed: %v", err)
	}

	got, err := barrier.Get(path)
	if err != nil {
		t.Fatalf("barrier get failed: %v", err)
	}

	if !bytes.Equal(got, plaintext) {
		t.Fatalf("got %q, want %q", got, plaintext)
	}
}

func TestBarrierZeroPlaintextAtRest(t *testing.T) {
	mem := NewMemBackend()
	kr := newTestKeyring(t)
	barrier := NewSecurityBarrier(mem, kr)

	path := "secret/credit_card"
	plaintext := []byte("4111-2222-3333-4444")

	if err := barrier.Put(path, plaintext); err != nil {
		t.Fatalf("put failed: %v", err)
	}

	raw, err := mem.Get(path)
	if err != nil {
		t.Fatalf("raw get failed: %v", err)
	}

	if bytes.Contains(raw, plaintext) {
		t.Fatal("CRITICAL SECURITY FLAW: plaintext was found inside untrusted storage!")
	}
}

func TestBarrierPathBindingTamper(t *testing.T) {
	mem := NewMemBackend()
	kr := newTestKeyring(t)
	barrier := NewSecurityBarrier(mem, kr)

	pathA := "users/alice"
	pathB := "users/bob"
	plaintext := []byte("alice-secret-key")

	if err := barrier.Put(pathA, plaintext); err != nil {
		t.Fatalf("put failed: %v", err)
	}

	rawAlice, err := mem.Get(pathA)
	if err != nil {
		t.Fatalf("raw get failed: %v", err)
	}
	if err := mem.Put(pathB, rawAlice); err != nil {
		t.Fatalf("raw put failed: %v", err)
	}

	_, err = barrier.Get(pathB)
	if !errors.Is(err, ErrCorruptEntry) {
		t.Fatalf("expected ErrCorruptEntry due to path swap, got %v", err)
	}
}

func TestBarrierSealedRejection(t *testing.T) {
	mem := NewMemBackend()
	barrier := NewSecurityBarrier(mem, nil) // no keyring (sealed)

	err := barrier.Put("any/path", []byte("data"))
	if !errors.Is(err, ErrBarrierSealed) {
		t.Fatalf("expected ErrBarrierSealed on Put, got %v", err)
	}

	_, err = barrier.Get("any/path")
	if !errors.Is(err, ErrBarrierSealed) {
		t.Fatalf("expected ErrBarrierSealed on Get, got %v", err)
	}
}

// TestBoltDBFileCorruption verifies that externally corrupting the BoltDB file
// causes AES-256-GCM authentication tag verification to fail on read.
func TestBoltDBFileCorruption(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "corrupt_test.db")

	bboltBackend, err := NewBoltBackend(dbPath, "kms_vault")
	if err != nil {
		t.Fatalf("create bolt backend failed: %v", err)
	}
	kr := newTestKeyring(t)
	barrier := NewSecurityBarrier(bboltBackend, kr)

	path := "secret/critical_data"
	original := []byte("super-sensitive-uncompromised-secret")

	if err := barrier.Put(path, original); err != nil {
		t.Fatalf("barrier put failed: %v", err)
	}

	got, err := barrier.Get(path)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("initial get failed: %v", err)
	}

	if err := bboltBackend.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read raw db file failed: %v", err)
	}

	idx := bytes.Index(dbBytes, []byte("key_version"))
	if idx == -1 {
		idx = len(dbBytes) - 64
	} else {
		idx += 25
	}

	dbBytes[idx] ^= 0xFF
	dbBytes[idx+1] ^= 0xAA

	if err := os.WriteFile(dbPath, dbBytes, 0o600); err != nil {
		t.Fatalf("write tampered db file failed: %v", err)
	}

	reopenedBackend, err := NewBoltBackend(dbPath, "kms_vault")
	if err != nil {
		t.Fatalf("reopen tampered bolt backend failed: %v", err)
	}
	defer reopenedBackend.Close()

	reopenedBarrier := NewSecurityBarrier(reopenedBackend, kr)

	_, err = reopenedBarrier.Get(path)
	if err == nil {
		t.Fatal("CRITICAL: Corrupted data passed decryption without error! Auth-tag check failed to trigger!")
	}

	if !errors.Is(err, ErrCorruptEntry) {
		t.Logf("tamper caused error as expected: %v", err)
	}
}
