package crypto

import (
	"encoding/json"
	"errors"
	"fmt"
)

// keyringFormatVersion identifies the serialized Keyring schema version.
const keyringFormatVersion = 1

// keyringAAD binds sealed keyring blobs cryptographically to their purpose.
var keyringAAD = []byte("kms/keyring/v1")

// Sentinel errors returned when looking up unknown key versions or opening corrupt keyrings.
var (
	ErrUnknownKeyVersion = errors.New("keyring: unknown key version")
	ErrInvalidKeyring    = errors.New("keyring: invalid or wrong root key")
)

// Keyring holds versioned KEKs along with the schema format and active version.
type Keyring struct {
	FormatVersion int               `json:"format_version"`
	ActiveVersion uint32            `json:"active_version"`
	Keys          map[uint32][]byte `json:"keys"`
}

// NewKeyring creates a new Keyring with v1 as the initial active KEK pinned in RAM.
func NewKeyring() (*Keyring, error) {
	k, err := GenerateKey()
	_ = LockMemory(k)
	if err != nil {
		return nil, err
	}
	return &Keyring{
		FormatVersion: keyringFormatVersion,
		ActiveVersion: 1,
		Keys:          map[uint32][]byte{1: k},
	}, nil
}

// Active returns the currently active KEK version number and its key material.
func (kr *Keyring) Active() (uint32, []byte) {
	return kr.ActiveVersion, kr.Keys[kr.ActiveVersion]
}

// Get returns the KEK for the requested version, or ErrUnknownKeyVersion if absent.
func (kr *Keyring) Get(version uint32) ([]byte, error) {
	k, ok := kr.Keys[version]
	if !ok || k == nil {
		return nil, ErrUnknownKeyVersion
	}
	return k, nil
}

// Rotate generates a new KEK pinned in RAM, increments ActiveVersion, and preserves older keys.
func (kr *Keyring) Rotate() (uint32, error) {
	k, err := GenerateKey()
	if err != nil {
		return 0, err
	}
	_ = LockMemory(k)
	kr.ActiveVersion++
	kr.Keys[kr.ActiveVersion] = k
	return kr.ActiveVersion, nil
}

// Zero wipes and unlocks all KEKs from physical RAM and resets ActiveVersion.
func (kr *Keyring) Zero() {
	for v, k := range kr.Keys {
		_ = UnlockMemory(k)
		delete(kr.Keys, v)
	}
	kr.ActiveVersion = 0
}

// Seal serializes the Keyring and encrypts it under rootKey with keyringAAD.
func (kr *Keyring) Seal(rootKey []byte) ([]byte, error) {
	plain, err := json.Marshal(kr)
	if err != nil {
		return nil, err
	}
	defer SecureZero(plain)
	return Encrypt(rootKey, plain, keyringAAD)
}

// OpenKeyring decrypts and validates a sealed Keyring blob, pinning all loaded KEKs in RAM.
func OpenKeyring(rootKey, blob []byte) (*Keyring, error) {
	plain, err := Decrypt(rootKey, blob, keyringAAD)
	if err != nil {
		return nil, ErrInvalidKeyring
	}
	defer SecureZero(plain)

	var kr Keyring
	if err := json.Unmarshal(plain, &kr); err != nil {
		return nil, ErrInvalidKeyring
	}
	if kr.FormatVersion != keyringFormatVersion {
		return nil, fmt.Errorf("keyring: unsupported format version %d", kr.FormatVersion)
	}
	if _, ok := kr.Keys[kr.ActiveVersion]; !ok {
		return nil, ErrInvalidKeyring
	}
	for _, k := range kr.Keys {
		_ = LockMemory(k)
	}
	return &kr, nil
}

// SealWithProvider serializes the Keyring and wraps it using the supplied CryptoProvider.
func (kr *Keyring) SealWithProvider(p CryptoProvider, keyID string) ([]byte, error) {
	plain, err := json.Marshal(kr)
	if err != nil {
		return nil, err
	}
	defer SecureZero(plain)
	return p.WrapKey(keyID, plain, keyringAAD)
}

// OpenKeyringWithProvider unwraps and parses a sealed Keyring using the supplied CryptoProvider.
func OpenKeyringWithProvider(p CryptoProvider, keyID string, blob []byte) (*Keyring, error) {
	plain, err := p.UnwrapKey(keyID, blob, keyringAAD)
	if err != nil {
		return nil, ErrInvalidKeyring
	}
	defer SecureZero(plain)
	var kr Keyring
	if err := json.Unmarshal(plain, &kr); err != nil {
		return nil, ErrInvalidKeyring
	}
	if kr.FormatVersion != keyringFormatVersion {
		return nil, fmt.Errorf("keyring: unsupported format version %d", kr.FormatVersion)
	}
	if _, ok := kr.Keys[kr.ActiveVersion]; !ok {
		return nil, ErrInvalidKeyring
	}
	for _, k := range kr.Keys {
		_ = LockMemory(k)
	}
	return &kr, nil
}
