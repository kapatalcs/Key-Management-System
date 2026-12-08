package crypto

import (
	"crypto/subtle"
	"errors"
	"sync"
)

// Sentinel errors returned by CryptoProvider implementations.
var (
	ErrKeyNotFound    = errors.New("crypto: key not found in provider")
	ErrHSMNotLoggedIn = errors.New("hsm: session not logged in (PKCS#11 CKR_USER_NOT_LOGGED_IN)")
	ErrHSMInvalidPIN  = errors.New("hsm: invalid PIN (PKCS#11 CKR_PIN_INCORRECT)")
)

// CryptoProvider abstracts key wrapping and unwrapping across software and HSM backends.
type CryptoProvider interface {
	Name() string
	WrapKey(keyID string, plaintext, aad []byte) ([]byte, error)
	UnwrapKey(keyID string, ciphertext, aad []byte) ([]byte, error)
	Close() error
}

// SoftwareProvider is an in-memory AES-256-GCM implementation of CryptoProvider.
type SoftwareProvider struct {
	mu   sync.RWMutex
	keys map[string][]byte
}

// NewSoftwareProvider creates a new SoftwareProvider instance.
func NewSoftwareProvider() *SoftwareProvider {
	return &SoftwareProvider{
		keys: make(map[string][]byte),
	}
}

// Name returns the identifier of this provider.
func (p *SoftwareProvider) Name() string {
	return "software-aes256-gcm"
}

// ImportKey stores a defensive copy of a 256-bit key under keyID.
func (p *SoftwareProvider) ImportKey(keyID string, rawKey []byte) error {
	if len(rawKey) != KeySize {
		return errors.New("crypto: invalid key size")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[keyID] = append([]byte(nil), rawKey...)
	return nil
}

// WrapKey encrypts plaintext and authenticates aad using the key stored under keyID.
func (p *SoftwareProvider) WrapKey(keyID string, plaintext, aad []byte) ([]byte, error) {
	p.mu.RLock()
	key, ok := p.keys[keyID]
	p.mu.RUnlock()
	if !ok {
		return nil, ErrKeyNotFound
	}
	return Encrypt(key, plaintext, aad)
}

// UnwrapKey decrypts ciphertext and verifies aad using the key stored under keyID.
func (p *SoftwareProvider) UnwrapKey(keyID string, ciphertext, aad []byte) ([]byte, error) {
	p.mu.RLock()
	key, ok := p.keys[keyID]
	p.mu.RUnlock()
	if !ok {
		return nil, ErrKeyNotFound
	}
	return Decrypt(key, ciphertext, aad)
}

// Close wipes all in-memory keys and releases provider resources.
func (p *SoftwareProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, k := range p.keys {
		clear(k)
		delete(p.keys, id)
	}
	return nil
}

// SoftHSMProvider simulates a PKCS#11 HSM token with PIN-gated sessions and non-extractable keys.
type SoftHSMProvider struct {
	mu       sync.RWMutex
	slotID   uint
	pin      string
	loggedIn bool
	keys     map[string][]byte
}

// NewSoftHSMProvider creates a new SoftHSMProvider bound to a slot ID and security officer PIN.
func NewSoftHSMProvider(slotID uint, soPIN string) *SoftHSMProvider {
	return &SoftHSMProvider{
		slotID: slotID,
		pin:    soPIN,
		keys:   make(map[string][]byte),
	}
}

// Name returns the identifier of this provider.
func (h *SoftHSMProvider) Name() string {
	return "pkcs11-softhsm"
}

// Login authenticates the PIN using constant-time comparison to mitigate timing attacks
// and unlocks the HSM session.
func (h *SoftHSMProvider) Login(pin string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(pin), []byte(h.pin)) != 1 {
		return ErrHSMInvalidPIN
	}
	h.loggedIn = true
	return nil
}

// Logout closes the active HSM session and re-locks cryptographic operations.
func (h *SoftHSMProvider) Logout() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loggedIn = false
	return nil
}

// GenerateKey generates a new non-extractable 256-bit key inside the HSM token
// while a session is authenticated.
func (h *SoftHSMProvider) GenerateKey(keyID string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.loggedIn {
		return ErrHSMNotLoggedIn
	}
	k, err := GenerateKey()
	if err != nil {
		return err
	}
	h.keys[keyID] = k
	return nil
}

// WrapKey encrypts plaintext and authenticates aad using the key stored under keyID.
func (h *SoftHSMProvider) WrapKey(keyID string, plaintext, aad []byte) ([]byte, error) {
	h.mu.RLock()
	if !h.loggedIn {
		h.mu.RUnlock()
		return nil, ErrHSMNotLoggedIn
	}
	key, ok := h.keys[keyID]
	h.mu.RUnlock()
	if !ok {
		return nil, ErrKeyNotFound
	}
	return Encrypt(key, plaintext, aad)
}

// UnwrapKey decrypts ciphertext and verifies aad using the key stored under keyID.
func (h *SoftHSMProvider) UnwrapKey(keyID string, ciphertext, aad []byte) ([]byte, error) {
	h.mu.RLock()
	if !h.loggedIn {
		h.mu.RUnlock()
		return nil, ErrHSMNotLoggedIn
	}
	key, ok := h.keys[keyID]
	h.mu.RUnlock()
	if !ok {
		return nil, ErrKeyNotFound
	}
	return Decrypt(key, ciphertext, aad)
}

// Close terminates the active PKCS#11 session (Logout) without deleting keys inside the HSM.
func (h *SoftHSMProvider) Close() error {
	return h.Logout()
}
