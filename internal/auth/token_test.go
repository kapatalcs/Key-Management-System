package auth

import (
	"errors"
	"testing"
	"time"

	"kms/internal/crypto"
	"kms/internal/storage"
)

func newTestTokenStore(t *testing.T) *TokenStore {
	t.Helper()
	mem := storage.NewMemBackend()
	kr, err := crypto.NewKeyring()
	if err != nil {
		t.Fatalf("failed to create keyring: %v", err)
	}
	barrier := storage.NewSecurityBarrier(mem, kr)
	return NewTokenStore(barrier)
}

func TestTokenCreateAndValidate(t *testing.T) {
	store := newTestTokenStore(t)

	policies := []string{"developer", "readonly"}
	ttl := 1 * time.Hour

	rawToken, tok, err := store.CreateToken(policies, ttl)
	if err != nil {
		t.Fatalf("create token failed: %v", err)
	}

	if rawToken == "" || tok == nil {
		t.Fatal("expected non-empty token")
	}

	got, err := store.ValidateToken(rawToken)
	if err != nil {
		t.Fatalf("validate token failed: %v", err)
	}

	if got.IDHash != HashToken(rawToken) {
		t.Fatalf("hash mismatch: got %s, want %s", got.IDHash, HashToken(rawToken))
	}
	if len(got.Policies) != 2 || got.Policies[0] != "developer" {
		t.Fatalf("unexpected policies: %v", got.Policies)
	}
	if got.Revoked {
		t.Fatal("fresh token must not be revoked")
	}
}

func TestTokenExpired(t *testing.T) {
	store := newTestTokenStore(t)

	rawToken, _, err := store.CreateToken([]string{"dev"}, -1*time.Minute)
	if err != nil {
		t.Fatalf("create token failed: %v", err)
	}

	_, err = store.ValidateToken(rawToken)
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
}

func TestTokenRevoked(t *testing.T) {
	store := newTestTokenStore(t)

	rawToken, _, err := store.CreateToken([]string{"admin"}, 1*time.Hour)
	if err != nil {
		t.Fatalf("create token failed: %v", err)
	}

	if err := store.RevokeToken(rawToken); err != nil {
		t.Fatalf("revoke token failed: %v", err)
	}

	_, err = store.ValidateToken(rawToken)
	if !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked, got %v", err)
	}
}

func TestTokenInvalidFormat(t *testing.T) {
	store := newTestTokenStore(t)

	_, err := store.ValidateToken("invalid-prefix-token")
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken, got %v", err)
	}
}

func TestTokenNotFound(t *testing.T) {
	store := newTestTokenStore(t)

	_, err := store.ValidateToken("s.0123456789abcdef0123456789abcdef")
	if !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("expected ErrTokenNotFound, got %v", err)
	}
}
