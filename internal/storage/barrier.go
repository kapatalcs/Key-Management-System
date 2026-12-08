package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"kms/internal/crypto"
)

// Sentinel errors returned when the barrier is sealed or ciphertext integrity checks fail.
var (
	ErrBarrierSealed = errors.New("barrier: sealed or no active keyring")
	ErrCorruptEntry  = errors.New("barrier: corrupt entry or authentication tag mismatch")
)

// Barrier defines the cryptographic trust boundary protecting untrusted Backend storage.
type Barrier interface {
	Put(path string, plaintext []byte) error
	Get(path string) ([]byte, error)
	Delete(path string) error
	List(prefix string) ([]string, error)
}

// BarrierEntry is the envelope persisted in Backend, pairing ciphertext Blob with its KEK KeyVersion.
type BarrierEntry struct {
	KeyVersion uint32 `json:"key_version"`
	Blob       []byte `json:"blob"` // Nonce || Ciphertext || AuthTag
}

// SecurityBarrier wraps an untrusted Backend with AES-256-GCM encryption and path-bound AAD.
type SecurityBarrier struct {
	mu      sync.RWMutex
	backend Backend
	keyring *crypto.Keyring
}

// NewSecurityBarrier creates a new SecurityBarrier wrapping backend with keyring.
func NewSecurityBarrier(backend Backend, keyring *crypto.Keyring) *SecurityBarrier {
	return &SecurityBarrier{
		backend: backend,
		keyring: keyring,
	}
}

// SetKeyring updates or clears the active Keyring inside the barrier.
func (b *SecurityBarrier) SetKeyring(kr *crypto.Keyring) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keyring = kr
}

// barrierAAD constructs the path-bound AAD ("kms/barrier/" + path) for context binding.
func barrierAAD(path string) []byte {
	return []byte("kms/barrier/" + path)
}

// Put encrypts plaintext using the active KEK and path-bound AAD, then persists the BarrierEntry to Backend.
func (b *SecurityBarrier) Put(path string, plaintext []byte) error {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.keyring == nil {
		return ErrBarrierSealed
	}

	version, kek := b.keyring.Active()
	blob, err := crypto.Encrypt(kek, plaintext, barrierAAD(path))
	if err != nil {
		return fmt.Errorf("barrier encrypt: %w", err)
	}

	entry := BarrierEntry{
		KeyVersion: version,
		Blob:       blob,
	}

	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("barrier marshal: %w", err)
	}

	return b.backend.Put(path, raw)
}

// Get loads the encrypted entry from Backend, verifies path-bound AAD and GCM integrity
// with the matching KEK version, and returns the decrypted plaintext.
func (b *SecurityBarrier) Get(path string) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.keyring == nil {
		return nil, ErrBarrierSealed
	}

	raw, err := b.backend.Get(path)
	if err != nil {
		return nil, err
	}

	var entry BarrierEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, ErrCorruptEntry
	}

	kek, err := b.keyring.Get(entry.KeyVersion)
	if err != nil {
		return nil, fmt.Errorf("barrier: key version error: %w", err)
	}

	plaintext, err := crypto.Decrypt(kek, entry.Blob, barrierAAD(path))
	if err != nil {
		return nil, ErrCorruptEntry
	}

	return plaintext, nil
}

// Delete removes the entry at path from the underlying Backend.
func (b *SecurityBarrier) Delete(path string) error {
	return b.backend.Delete(path)
}

// List returns all key paths matching prefix from the underlying Backend.
func (b *SecurityBarrier) List(prefix string) ([]string, error) {
	return b.backend.List(prefix)
}
