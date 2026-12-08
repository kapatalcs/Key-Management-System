package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// GenesisHash is the initial PrevHash value used for the first audit log entry (Index 1).
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEvent captures structured metadata for a security-relevant KMS operation.
type AuditEvent struct {
	Timestamp      time.Time `json:"timestamp"`
	Type           string    `json:"type"`
	ActorTokenHash string    `json:"actor_token_hash,omitempty"`
	Path           string    `json:"path,omitempty"`
	Operation      string    `json:"operation,omitempty"`
	Allowed        bool      `json:"allowed"`
	Error          string    `json:"error,omitempty"`
}

// AuditEntry wraps an AuditEvent with monotonic indexing and SHA-256 hash-chain links.
type AuditEntry struct {
	Index    uint64     `json:"index"`
	PrevHash string     `json:"prev_hash"`
	Event    AuditEvent `json:"event"`
	Hash     string     `json:"hash"`
}

// ComputeHash deterministically computes the SHA-256 hex digest of an AuditEntry.
func (e *AuditEntry) ComputeHash() (string, error) {
	eventBytes, err := json.Marshal(e.Event)
	if err != nil {
		return "", fmt.Errorf("audit: marshal event: %w", err)
	}
	payload := fmt.Sprintf("%d:%s:%s", e.Index, e.PrevHash, string(eventBytes))
	h := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(h[:]), nil
}
