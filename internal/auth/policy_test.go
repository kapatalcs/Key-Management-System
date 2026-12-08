package auth

import (
	"testing"

	"kms/internal/crypto"
	"kms/internal/storage"
)

func newTestPolicyEngine(t *testing.T) *PolicyEngine {
	t.Helper()
	mem := storage.NewMemBackend()
	kr, err := crypto.NewKeyring()
	if err != nil {
		t.Fatalf("failed to create keyring: %v", err)
	}
	barrier := storage.NewSecurityBarrier(mem, kr)
	return NewPolicyEngine(barrier)
}

func TestMatchPath(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"v1/kv/dev/db", "v1/kv/dev/db", true},
		{"v1/kv/dev/db", "v1/kv/dev/redis", false},
		{"v1/kv/dev/*", "v1/kv/dev/db", true},
		{"v1/kv/dev/*", "v1/kv/dev/any/sub/path", true},
		{"v1/kv/dev/*", "v1/kv/prod/db", false},
	}

	for _, c := range cases {
		got := MatchPath(c.pattern, c.path)
		if got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v; want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestPolicyEvaluateRoot(t *testing.T) {
	engine := newTestPolicyEngine(t)

	allowed, err := engine.Evaluate([]string{"root"}, "any/path/whatsoever", CapDelete)
	if err != nil || !allowed {
		t.Fatalf("root must be allowed for everything: allowed=%v err=%v", allowed, err)
	}
}

func TestPolicyEvaluateCapabilities(t *testing.T) {
	engine := newTestPolicyEngine(t)

	p := &Policy{
		Name: "dev-policy",
		Rules: []PathRule{
			{
				Pattern:      "v1/kv/dev/*",
				Capabilities: []string{CapCreate, CapRead, CapUpdate},
			},
			{
				Pattern:      "v1/kv/dev/secret_forbidden",
				Capabilities: []string{CapDeny},
			},
			{
				Pattern:      "v1/kv/prod/db",
				Capabilities: []string{CapRead},
			},
		},
	}

	if err := engine.PutPolicy(p); err != nil {
		t.Fatalf("put policy failed: %v", err)
	}

	allowed, err := engine.Evaluate([]string{"dev-policy"}, "v1/kv/dev/myapp", CapRead)
	if err != nil || !allowed {
		t.Fatalf("expected allowed on dev/myapp read: %v", err)
	}

	allowed, err = engine.Evaluate([]string{"dev-policy"}, "v1/kv/dev/myapp", CapDelete)
	if err != nil || allowed {
		t.Fatalf("expected denied on dev/myapp delete: allowed=%v err=%v", allowed, err)
	}

	allowed, err = engine.Evaluate([]string{"dev-policy"}, "v1/kv/dev/secret_forbidden", CapRead)
	if err != nil || allowed {
		t.Fatalf("expected deny to win on secret_forbidden: allowed=%v err=%v", allowed, err)
	}

	allowed, err = engine.Evaluate([]string{"dev-policy"}, "v1/kv/random/path", CapRead)
	if err != nil || allowed {
		t.Fatalf("expected default deny on random path: allowed=%v err=%v", allowed, err)
	}
}
