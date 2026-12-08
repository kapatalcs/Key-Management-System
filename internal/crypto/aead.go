package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// KeySize defines the required AES-256 key length (32 bytes / 256 bits).
const KeySize = 32

// ErrDecrypt is the generic error returned on any decryption or GCM AuthTag verification failure.
var ErrDecrypt = errors.New("crypto: decryption failed")

// GenerateKey returns a fresh 256-bit key sourced from the OS CSPRNG.
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("crypto: generate key: %w", err)
	}
	return key, nil
}

// Encrypt seals plaintext with AES-256-GCM using a fresh 12-byte random Nonce.
// The output format is "nonce || ciphertext || tag"; aad is authenticated without being encrypted.
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: nonce: %w", err)
	}
	// Seal appends to nonce, so the result is nonce || ct || tag.
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// Decrypt opens an encrypted blob ("nonce || ciphertext || tag") and verifies aad integrity.
// All failures return the generic ErrDecrypt to prevent error oracle leaks.
func Decrypt(key, blob, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrDecrypt
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// newGCM validates key length and returns an AES-256-GCM AEAD cipher instance.
func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("crypto: key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
