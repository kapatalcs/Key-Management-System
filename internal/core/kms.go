package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"kms/internal/audit"
	"kms/internal/auth"
	"kms/internal/crypto"
	"kms/internal/crypto/shamir"
	"kms/internal/engine"
	"kms/internal/storage"
)

// keyringPath is the Backend storage path for the sealed keyring blob.
const keyringPath = "core/keyring"

// Standard sentinel errors returned by KMS state, auth, and replay checks.
var (
	ErrSealed             = errors.New("kms: sealed")
	ErrAlreadyUnsealed    = errors.New("kms: already unsealed")
	ErrAlreadyInitialized = errors.New("kms: already initialized")
	ErrNotInitialized     = errors.New("kms: not initialized")
	ErrNotEnoughShares    = errors.New("kms: not enough shares")
	ErrInvalidShares      = errors.New("kms: invalid shares")
	ErrUnauthorized       = errors.New("kms: unauthorized")
	ErrTokenRevoked       = errors.New("kms: token revoked")
	ErrPermissionDenied   = errors.New("kms: permission denied")
	ErrReplayDetected     = errors.New("kms: replay attack detected (duplicate nonce)")
	ErrMissingNonce       = errors.New("kms: missing request nonce")
)

// State represents the operational seal state of the KMS.
type State int

// KMS seal state constants.
const (
	Sealed State = iota
	Unsealed
)

// String returns the human-readable name of the KMS state.
func (s State) String() string {
	switch s {
	case Sealed:
		return "Sealed"
	case Unsealed:
		return "Unsealed"
	default:
		return "Unknown"
	}
}

// EncryptedSecret holds an AES-256-GCM encrypted payload (Ciphertext),
// its KEK-wrapped data key (WrappedDEK), and the KEK version used.
type EncryptedSecret struct {
	Ciphertext []byte
	WrappedDEK []byte
	KeyVersion uint32
}

// KMS is the core engine coordinating key lifecycle, the Seal/Unseal state machine,
// Secret Engine routing, RBAC authorization, replay protection, and audit logging.
type KMS struct {
	mu           sync.RWMutex
	state        State
	rootKey      []byte
	keyring      *crypto.Keyring
	backend      storage.Backend
	shamir       *shamir.ShamirManager
	router       *engine.Router
	tokenStore   *auth.TokenStore
	policyEngine *auth.PolicyEngine
	auditLogger  *audit.AuditLogger
	nonceMu      sync.Mutex
	seenNonces   map[string]struct{}
	requireNonce bool
}

// New creates a new KMS instance initialized in the Sealed state.
func New(backend storage.Backend, sm *shamir.ShamirManager) *KMS {
	return &KMS{state: Sealed, backend: backend, shamir: sm}
}

// State returns the current seal state of the KMS.
func (k *KMS) State() State {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.state
}

// Init performs one-time initialization by generating a Root Key and v1 Keyring.
// It splits the Root Key into Shamir shares without ever persisting it to disk,
// stores only the sealed keyring blob in the Backend, and zeroes the Root Key from memory.
func (k *KMS) Init() ([][]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if _, err := k.backend.Get(keyringPath); err == nil {
		return nil, ErrAlreadyInitialized
	} else if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}

	root, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	defer crypto.SecureZero(root)

	kr, err := crypto.NewKeyring()
	if err != nil {
		return nil, err
	}
	defer kr.Zero()

	blob, err := kr.Seal(root)
	if err != nil {
		return nil, err
	}

	shares, err := k.shamir.Split(root)
	if err != nil {
		return nil, fmt.Errorf("kms: split root key: %w", err)
	}

	if err := k.backend.Put(keyringPath, blob); err != nil {
		return nil, err
	}
	return shares, nil
}

// Unseal recombines Shamir shares to decrypt and verify the persisted Keyring via GCM,
// mounts the KV, PKI, and ACME engines, and pins rootKey in physical RAM (LockMemory).
// Invalid shares leave the KMS Sealed and are recorded in the Audit Log.
func (k *KMS) Unseal(shares [][]byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if k.state == Unsealed {
		return ErrAlreadyUnsealed
	}
	if len(shares) < k.shamir.Threshold {
		k.logAudit(audit.AuditEvent{Type: "unseal", Allowed: false, Error: ErrNotEnoughShares.Error()})
		return ErrNotEnoughShares
	}

	blob, err := k.backend.Get(keyringPath)
	if errors.Is(err, storage.ErrNotFound) {
		return ErrNotInitialized
	}
	if err != nil {
		return err
	}

	root, err := k.shamir.Combine(shares)
	if err != nil {
		k.logAudit(audit.AuditEvent{Type: "unseal", Allowed: false, Error: ErrInvalidShares.Error()})
		return ErrInvalidShares
	}
	defer crypto.SecureZero(root)
	kr, err := crypto.OpenKeyring(root, blob)
	if err != nil {
		k.logAudit(audit.AuditEvent{Type: "unseal", Allowed: false, Error: ErrInvalidShares.Error()})
		return ErrInvalidShares
	}

	barrier := storage.NewSecurityBarrier(k.backend, kr)
	kv := engine.NewKVEngine(barrier)
	pki := engine.NewPKIEngine(barrier)
	acme := engine.NewACMEEngine(barrier, pki)
	r := engine.NewRouter()

	if err := r.Mount("v1/kv/", kv); err != nil {
		return err
	}
	if err := r.Mount("v1/pki/", pki); err != nil {
		return err
	}
	if err := r.Mount("v1/acme/", acme); err != nil {
		return err
	}

	k.tokenStore = auth.NewTokenStore(barrier)
	k.policyEngine = auth.NewPolicyEngine(barrier)

	k.router = r
	k.rootKey = append([]byte(nil), root...)
	_ = crypto.LockMemory(k.rootKey)
	k.keyring = kr
	k.state = Unsealed
	k.logAudit(audit.AuditEvent{Type: "unseal", Allowed: true})
	return nil
}

// Seal wipes rootKey and all Keyring KEKs from physical RAM (UnlockMemory/Zero),
// tears down mounted engines, transitions to Sealed, and writes an audit event.
func (k *KMS) Seal() {
	k.mu.Lock()
	defer k.mu.Unlock()
	_ = crypto.UnlockMemory(k.rootKey)
	k.rootKey = nil
	if k.keyring != nil {
		k.keyring.Zero()
		k.keyring = nil
		k.router = nil
		k.tokenStore = nil
		k.policyEngine = nil
	}
	k.state = Sealed
	k.logAudit(audit.AuditEvent{Type: "seal", Allowed: true})

}

// EncryptSecret encrypts plaintext using a fresh CSPRNG DEK, wraps the DEK under
// the active KEK with version-bound AAD, and returns the resulting EncryptedSecret.
func (k *KMS) EncryptSecret(plaintext []byte) (*EncryptedSecret, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.state == Sealed {
		return nil, ErrSealed
	}

	version, kek := k.keyring.Active()

	dek, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	defer crypto.SecureZero(dek)

	ct, err := crypto.Encrypt(dek, plaintext, nil) // path-bound AAD comes with the barrier
	if err != nil {
		return nil, err
	}
	wrapped, err := crypto.Encrypt(kek, dek, wrapAAD(version))
	if err != nil {
		return nil, err
	}
	return &EncryptedSecret{Ciphertext: ct, WrappedDEK: wrapped, KeyVersion: version}, nil
}

// DecryptSecret unwraps the DEK using the historical KEK matching KeyVersion
// and decrypts the EncryptedSecret back to plaintext.
func (k *KMS) DecryptSecret(es *EncryptedSecret) ([]byte, error) {
	if es == nil {
		return nil, errors.New("kms: nil encrypted secret")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.state == Sealed {
		return nil, ErrSealed
	}

	kek, err := k.keyring.Get(es.KeyVersion)
	if err != nil {
		return nil, err
	}
	dek, err := crypto.Decrypt(kek, es.WrappedDEK, wrapAAD(es.KeyVersion))
	if err != nil {
		return nil, err
	}
	defer crypto.SecureZero(dek)

	return crypto.Decrypt(dek, es.Ciphertext, nil)
}

// wrapAAD builds a 12-byte AAD ("kms/dek" || big-endian version) to bind
// a WrappedDEK cryptographically to the KEK version that wrapped it.
func wrapAAD(version uint32) []byte {
	aad := make([]byte, 0, 12)
	aad = append(aad, "kms/dek"...)
	return binary.BigEndian.AppendUint32(aad, version)
}

// HandleRequest enforces five sequential security gates: Sealed state check,
// Nonce-based replay protection, Opaque Token authentication, path-based RBAC policy
// evaluation, and engine routing. All allow/deny decisions are recorded in the Audit Log.
func (k *KMS) HandleRequest(req *engine.Request) (*engine.Response, error) {
	if req == nil {
		return nil, engine.ErrInvalidRequest
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.state == Sealed || k.router == nil {
		return nil, ErrSealed
	}
	k.nonceMu.Lock()
	reqNonceRequired := k.requireNonce
	k.nonceMu.Unlock()
	if reqNonceRequired && req.Nonce == "" {
		return nil, ErrMissingNonce
	}
	if req.Nonce != "" {
		k.nonceMu.Lock()
		if k.seenNonces == nil {
			k.seenNonces = make(map[string]struct{})
		}
		if _, exists := k.seenNonces[req.Nonce]; exists {
			k.nonceMu.Unlock()
			k.logAudit(audit.AuditEvent{
				Type:      "replay",
				Path:      req.Path,
				Operation: string(req.Operation),
				Allowed:   false,
				Error:     ErrReplayDetected.Error(),
			})
			return nil, ErrReplayDetected
		}
		k.seenNonces[req.Nonce] = struct{}{}
		k.nonceMu.Unlock()
	}
	if req.Token == "" {
		k.logAudit(audit.AuditEvent{
			Type:      "auth",
			Path:      req.Path,
			Operation: string(req.Operation),
			Allowed:   false,
			Error:     ErrUnauthorized.Error(),
		})
		return nil, ErrUnauthorized
	}
	tok, err := k.tokenStore.ValidateToken(req.Token)
	if err != nil {
		k.logAudit(audit.AuditEvent{
			Type:           "auth",
			ActorTokenHash: hashToken(req.Token),
			Path:           req.Path,
			Operation:      string(req.Operation),
			Allowed:        false,
			Error:          err.Error(),
		})
		return nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	cap := opToCapability(req.Operation)
	allowed, err := k.policyEngine.Evaluate(tok.Policies, req.Path, cap)
	if !allowed {
		k.logAudit(audit.AuditEvent{
			Type:           "request",
			ActorTokenHash: hashToken(req.Token),
			Path:           req.Path,
			Operation:      string(req.Operation),
			Allowed:        false,
			Error:          ErrPermissionDenied.Error(),
		})
		return nil, ErrPermissionDenied
	}
	resp, err := k.router.Route(req)
	if err != nil {
		k.logAudit(audit.AuditEvent{
			Type:           "request",
			ActorTokenHash: hashToken(req.Token),
			Path:           req.Path,
			Operation:      string(req.Operation),
			Allowed:        true,
			Error:          err.Error(),
		})
		return nil, err
	}
	k.logAudit(audit.AuditEvent{
		Type:           "request",
		ActorTokenHash: hashToken(req.Token),
		Path:           req.Path,
		Operation:      string(req.Operation),
		Allowed:        true,
	})
	return resp, nil
}

// opToCapability maps an engine.Operation to its corresponding RBAC capability string.
func opToCapability(op engine.Operation) string {
	switch op {
	case engine.OpRead:
		return auth.CapRead
	case engine.OpWrite:
		return auth.CapCreate
	case engine.OpDelete:
		return auth.CapDelete
	case engine.OpList:
		return auth.CapList
	default:
		return string(op)
	}
}

// CreateToken issues a new Opaque Token with the given policies and TTL via TokenStore.
func (k *KMS) CreateToken(policies []string, ttl time.Duration) (string, *auth.Token, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.state == Sealed || k.tokenStore == nil {
		return "", nil, ErrSealed
	}
	return k.tokenStore.CreateToken(policies, ttl)
}

// PutPolicy creates or updates an RBAC policy via PolicyEngine.
func (k *KMS) PutPolicy(p *auth.Policy) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.state == Sealed || k.policyEngine == nil {
		return ErrSealed
	}
	return k.policyEngine.PutPolicy(p)
}

// SetAuditLogger attaches an external hash-chain AuditLogger to the KMS.
func (k *KMS) SetAuditLogger(l *audit.AuditLogger) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.auditLogger = l
}

// logAudit appends an AuditEvent when an AuditLogger is configured.
func (k *KMS) logAudit(ev audit.AuditEvent) {
	if k.auditLogger != nil {
		_, _ = k.auditLogger.Log(ev)
	}
}

// hashToken returns the SHA-256 hex digest of a raw token for safe audit logging.
func hashToken(raw string) string {
	if raw == "" {
		return ""
	}
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// RotateKey generates a new active KEK while preserving historical versions, seals and
// persists the updated Keyring to the Backend, and logs the rotation to the Audit Log.
func (k *KMS) RotateKey() (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.state == Sealed || k.keyring == nil {
		return 0, ErrSealed
	}

	newVer, err := k.keyring.Rotate()
	if err != nil {
		return 0, err
	}

	blob, err := k.keyring.Seal(k.rootKey)
	if err != nil {
		return 0, err
	}
	if err := k.backend.Put(keyringPath, blob); err != nil {
		return 0, err
	}

	k.logAudit(audit.AuditEvent{Type: "key_rotate", Allowed: true})
	return newVer, nil
}

// RewrapSecret migrates an EncryptedSecret to the active KEK version by unwrapping and
// re-wrapping only the 32-byte WrappedDEK without decrypting Ciphertext (Zero-Plaintext Rewrap).
func (k *KMS) RewrapSecret(es *EncryptedSecret) (*EncryptedSecret, error) {
	if es == nil {
		return nil, errors.New("kms: nil encrypted secret")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.state == Sealed || k.keyring == nil {
		return nil, ErrSealed
	}

	oldKEK, err := k.keyring.Get(es.KeyVersion)
	if err != nil {
		return nil, err
	}
	dek, err := crypto.Decrypt(oldKEK, es.WrappedDEK, wrapAAD(es.KeyVersion))
	if err != nil {
		return nil, err
	}
	defer crypto.SecureZero(dek)

	activeVer, activeKEK := k.keyring.Active()
	newWrapped, err := crypto.Encrypt(activeKEK, dek, wrapAAD(activeVer))
	if err != nil {
		return nil, err
	}

	return &EncryptedSecret{
		Ciphertext: es.Ciphertext,
		WrappedDEK: newWrapped,
		KeyVersion: activeVer,
	}, nil
}

// SetRequireNonce toggles strict Nonce enforcement (strict=true) for replay protection.
func (k *KMS) SetRequireNonce(strict bool) {
	k.nonceMu.Lock()
	defer k.nonceMu.Unlock()
	k.requireNonce = strict
}

// Authorize validates a raw token and evaluates RBAC permissions for the given path and capability.
func (k *KMS) Authorize(rawToken, path, capability string) error {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.state == Sealed || k.tokenStore == nil || k.policyEngine == nil {
		return ErrSealed
	}
	if rawToken == "" {
		return ErrUnauthorized
	}
	tok, err := k.tokenStore.ValidateToken(rawToken)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	allowed, err := k.policyEngine.Evaluate(tok.Policies, path, capability)
	if err != nil || !allowed {
		return ErrPermissionDenied
	}
	return nil
}
