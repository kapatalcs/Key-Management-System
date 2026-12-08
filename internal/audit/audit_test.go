package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLogAndVerifyValidChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")

	logger1, err := NewFileLogger(path)
	if err != nil {
		t.Fatalf("new file logger failed: %v", err)
	}

	e1, err := logger1.Log(AuditEvent{
		Type:    "unseal",
		Allowed: true,
	})
	if err != nil {
		t.Fatalf("log 1 failed: %v", err)
	}
	if e1.Index != 1 || e1.PrevHash != GenesisHash {
		t.Fatalf("unexpected entry 1: index=%d, prev=%s", e1.Index, e1.PrevHash)
	}

	e2, err := logger1.Log(AuditEvent{
		Type:           "request",
		ActorTokenHash: "abc123hash",
		Path:           "v1/kv/secret",
		Operation:      "read",
		Allowed:        true,
	})
	if err != nil {
		t.Fatalf("log 2 failed: %v", err)
	}
	if e2.Index != 2 || e2.PrevHash != e1.Hash {
		t.Fatalf("entry 2 not linked to entry 1: got prev=%s, want=%s", e2.PrevHash, e1.Hash)
	}

	if err := logger1.Close(); err != nil {
		t.Fatalf("close logger1 failed: %v", err)
	}

	logger2, err := NewFileLogger(path)
	if err != nil {
		t.Fatalf("reopen file logger failed: %v", err)
	}

	e3, err := logger2.Log(AuditEvent{
		Type:           "request",
		ActorTokenHash: "def456hash",
		Path:           "v1/kv/prod",
		Operation:      "write",
		Allowed:        false,
		Error:          "permission denied",
	})
	if err != nil {
		t.Fatalf("log 3 failed: %v", err)
	}
	if e3.Index != 3 || e3.PrevHash != e2.Hash {
		t.Fatalf("entry 3 not linked after restart: index=%d, got prev=%s, want=%s", e3.Index, e3.PrevHash, e2.Hash)
	}

	if err := logger2.Close(); err != nil {
		t.Fatalf("close logger2 failed: %v", err)
	}

	if err := VerifyChain(path); err != nil {
		t.Fatalf("expected valid chain, got error: %v", err)
	}
}

func TestAuditTamperDeleteLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")

	logger, err := NewFileLogger(path)
	if err != nil {
		t.Fatalf("new file logger failed: %v", err)
	}

	_, _ = logger.Log(AuditEvent{Type: "unseal", Allowed: true})
	_, _ = logger.Log(AuditEvent{Type: "request", Path: "v1/kv/stolen-secret", Operation: "read", Allowed: true})
	_, _ = logger.Log(AuditEvent{Type: "seal", Allowed: true})
	_ = logger.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}

	tampered := lines[0] + "\n" + lines[2] + "\n"
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatalf("write tampered file failed: %v", err)
	}

	err = VerifyChain(path)
	if !errors.Is(err, ErrChainTampered) {
		t.Fatalf("expected ErrChainTampered when middle line deleted, got: %v", err)
	}
}

func TestAuditTamperModifyContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")

	logger, err := NewFileLogger(path)
	if err != nil {
		t.Fatalf("new file logger failed: %v", err)
	}

	_, _ = logger.Log(AuditEvent{
		Type:      "request",
		Path:      "v1/kv/admin",
		Operation: "write",
		Allowed:   false,
		Error:     "permission denied",
	})
	_ = logger.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file failed: %v", err)
	}
	modified := strings.ReplaceAll(string(raw), `"allowed":false`, `"allowed":true`)
	if err := os.WriteFile(path, []byte(modified), 0600); err != nil {
		t.Fatalf("write modified file failed: %v", err)
	}

	err = VerifyChain(path)
	if !errors.Is(err, ErrChainTampered) {
		t.Fatalf("expected ErrChainTampered when content modified, got: %v", err)
	}
}
