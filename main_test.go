package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"kms/internal/core"
	"kms/internal/crypto"
	"kms/internal/crypto/shamir"
	"kms/internal/storage"
)

func TestEnvelopeEncryptionRoundTrip(t *testing.T) {
	kek, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate kek failed: %v", err)
	}

	dek, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate dek failed: %v", err)
	}

	original := []byte("my secret payload")

	ciphertext, err := crypto.Encrypt(dek, original, nil)
	if err != nil {
		t.Fatalf("encrypt secret failed: %v", err)
	}

	aad := []byte("kms/dek/v1")
	wrappedDEK, err := crypto.Encrypt(kek, dek, aad)
	if err != nil {
		t.Fatalf("wrap dek failed: %v", err)
	}

	encryptedSecret := core.EncryptedSecret{
		Ciphertext: ciphertext,
		WrappedDEK: wrappedDEK,
		KeyVersion: 1,
	}

	unwrappedDEK, err := crypto.Decrypt(kek, encryptedSecret.WrappedDEK, aad)
	if err != nil {
		t.Fatalf("unwrap dek failed: %v", err)
	}

	decrypted, err := crypto.Decrypt(unwrappedDEK, encryptedSecret.Ciphertext, nil)
	if err != nil {
		t.Fatalf("decrypt secret failed: %v", err)
	}

	if !bytes.Equal(original, decrypted) {
		t.Fatalf("decrypted secret does not match original: got %s, want %s", decrypted, original)
	}
}

func TestKMSLifecycleEndToEnd(t *testing.T) {
	backend := storage.NewMemBackend()
	sm, err := shamir.NewShamirManager(totalShares, 3)
	if err != nil {
		t.Fatalf("new shamir manager failed: %v", err)
	}

	kms := core.New(backend, sm)
	if kms.State() != core.Sealed {
		t.Fatalf("expected initial state Sealed, got %s", kms.State())
	}

	shares, err := kms.Init()
	if err != nil {
		t.Fatalf("kms init failed: %v", err)
	}
	if len(shares) != totalShares {
		t.Fatalf("expected %d shares, got %d", totalShares, len(shares))
	}

	if err := kms.Unseal(shares[:3]); err != nil {
		t.Fatalf("kms unseal failed: %v", err)
	}
	if kms.State() != core.Unsealed {
		t.Fatalf("expected state Unsealed, got %s", kms.State())
	}

	secretPayload := []byte("top-secret-kms-payload-12345")
	es, err := kms.EncryptSecret(secretPayload)
	if err != nil {
		t.Fatalf("encrypt secret failed: %v", err)
	}
	if es.KeyVersion != 1 {
		t.Fatalf("expected key version 1, got %d", es.KeyVersion)
	}

	decrypted, err := kms.DecryptSecret(es)
	if err != nil {
		t.Fatalf("decrypt secret failed: %v", err)
	}
	if !bytes.Equal(secretPayload, decrypted) {
		t.Fatalf("payload mismatch: got %s, want %s", decrypted, secretPayload)
	}

	kms.Seal()
	if kms.State() != core.Sealed {
		t.Fatalf("expected state Sealed after seal, got %s", kms.State())
	}

	if _, err := kms.EncryptSecret(secretPayload); !errors.Is(err, core.ErrSealed) {
		t.Fatalf("expected ErrSealed on encrypt, got %v", err)
	}
	if _, err := kms.DecryptSecret(es); !errors.Is(err, core.ErrSealed) {
		t.Fatalf("expected ErrSealed on decrypt, got %v", err)
	}
}

func TestFileBackendPersistenceAcrossRestarts(t *testing.T) {
	tempDir := filepath.Join(t.TempDir(), "kms-data")
	backend1, err := storage.NewFileBackend(tempDir)
	if err != nil {
		t.Fatalf("new file backend failed: %v", err)
	}

	sm, err := shamir.NewShamirManager(totalShares, 3)
	if err != nil {
		t.Fatalf("new shamir manager failed: %v", err)
	}

	kms1 := core.New(backend1, sm)
	shares, err := kms1.Init()
	if err != nil {
		t.Fatalf("kms1 init failed: %v", err)
	}

	if err := kms1.Unseal(shares[:3]); err != nil {
		t.Fatalf("kms1 unseal failed: %v", err)
	}

	secretPayload := []byte("persistent-secret-data")
	es, err := kms1.EncryptSecret(secretPayload)
	if err != nil {
		t.Fatalf("kms1 encrypt failed: %v", err)
	}

	backend2, err := storage.NewFileBackend(tempDir)
	if err != nil {
		t.Fatalf("new file backend 2 failed: %v", err)
	}
	kms2 := core.New(backend2, sm)

	if kms2.State() != core.Sealed {
		t.Fatalf("restarted kms must be Sealed initially, got %s", kms2.State())
	}

	if err := kms2.Unseal([][]byte{shares[1], shares[3], shares[4]}); err != nil {
		t.Fatalf("kms2 unseal failed: %v", err)
	}

	decrypted, err := kms2.DecryptSecret(es)
	if err != nil {
		t.Fatalf("kms2 decrypt failed: %v", err)
	}

	if !bytes.Equal(secretPayload, decrypted) {
		t.Fatalf("decrypted payload mismatch across restart: got %s, want %s", decrypted, secretPayload)
	}
}
