package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"kms/internal/storage"
)

// Sentinel errors returned during token validation and revocation.
var (
	ErrTokenNotFound = errors.New("auth: token not found")
	ErrTokenExpired  = errors.New("auth: token expired")
	ErrTokenRevoked  = errors.New("auth: token revoked")
	ErrInvalidToken  = errors.New("auth: invalid token format")
)

// Token represents an authenticated session and its attached RBAC policies.
type Token struct {
	IDHash    string        `json:"id_hash"`
	Policies  []string      `json:"policies"`
	CreatedAt time.Time     `json:"created_at"`
	TTL       time.Duration `json:"ttl"`
	ExpiresAt time.Time     `json:"expires_at"`
	Revoked   bool          `json:"revoked"`
}

// GenerateToken produces an unpredictable 256-bit opaque token ("s.<hex>") from the OS CSPRNG.
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return "s." + hex.EncodeToString(b), nil
}

// HashToken returns the SHA-256 hex digest of a raw token for safe storage indexing.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// TokenStore manages the creation, validation, and revocation of opaque tokens.
type TokenStore struct {
	mu      sync.RWMutex
	barrier storage.Barrier
}

// NewTokenStore creates a new TokenStore backed by barrier.
func NewTokenStore(barrier storage.Barrier) *TokenStore {
	return &TokenStore{
		barrier: barrier,
	}
}

// tokenPath returns the SecurityBarrier storage path for a hashed token.
func tokenPath(hash string) string {
	return "auth/tokens/" + hash
}

// CreateToken generates a new opaque token, persists its SHA-256 hash and metadata,
// and returns the plaintext token once to the caller.
func (s *TokenStore) CreateToken(policies []string, ttl time.Duration) (string, *Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := GenerateToken()
	if err != nil {
		return "", nil, err
	}

	h := HashToken(raw)

	now := time.Now()
	tok := &Token{
		IDHash:    h,
		Policies:  policies,
		CreatedAt: now,
		TTL:       ttl,
		ExpiresAt: now.Add(ttl),
		Revoked:   false,
	}

	data, err := json.Marshal(tok)
	if err != nil {
		return "", nil, err
	}

	if err := s.barrier.Put(tokenPath(h), data); err != nil {
		return "", nil, err
	}

	return raw, tok, nil
}

// ValidateToken verifies a raw token's format, existence, revocation status, and TTL expiration.
func (s *TokenStore) ValidateToken(rawToken string) (*Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !strings.HasPrefix(rawToken, "s.") {
		return nil, ErrInvalidToken
	}

	h := HashToken(rawToken)

	data, err := s.barrier.Get(tokenPath(h))
	if err == storage.ErrNotFound {
		return nil, ErrTokenNotFound
	}
	if err != nil {
		return nil, err
	}

	var tok Token
	if err := json.Unmarshal(data, &tok); err != nil {
		return nil, err
	}

	if tok.Revoked {
		return nil, ErrTokenRevoked
	}

	if time.Now().After(tok.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	return &tok, nil
}

// RevokeToken permanently marks the specified token as revoked in storage.
func (s *TokenStore) RevokeToken(rawToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !strings.HasPrefix(rawToken, "s.") {
		return ErrInvalidToken
	}

	h := HashToken(rawToken)
	data, err := s.barrier.Get(tokenPath(h))
	if errors.Is(err, storage.ErrNotFound) {
		return ErrTokenNotFound
	}
	if err != nil {
		return err
	}

	var tok Token
	if err := json.Unmarshal(data, &tok); err != nil {
		return err
	}

	tok.Revoked = true
	updated, err := json.Marshal(tok)
	if err != nil {
		return err
	}

	return s.barrier.Put(tokenPath(h), updated)
}
