package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"kms/internal/storage"
)

// Sentinel errors returned when a policy is missing or access is denied.
var (
	ErrPolicyNotFound   = errors.New("policy: policy not found")
	ErrPermissionDenied = errors.New("policy: permission denied")
)

// Supported RBAC capability constants.
const (
	CapCreate = "create"
	CapRead   = "read"
	CapUpdate = "update"
	CapDelete = "delete"
	CapList   = "list"
	CapDeny   = "deny"
)

// PathRule grants or denies a set of capabilities for paths matching Pattern.
type PathRule struct {
	Pattern      string   `json:"pattern"`      // e.g., "v1/kv/dev/*" or "v1/kv/prod/db"
	Capabilities []string `json:"capabilities"` // e.g., ["read", "create"] or ["deny"]
}

// Policy defines a named collection of PathRules assigned to a role.
type Policy struct {
	Name  string     `json:"name"` // e.g., "developer", "admin"
	Rules []PathRule `json:"rules"`
}

// PolicyEngine persists RBAC policies behind SecurityBarrier and evaluates access requests.
type PolicyEngine struct {
	mu      sync.RWMutex
	barrier storage.Barrier
}

// NewPolicyEngine creates a new PolicyEngine backed by barrier.
func NewPolicyEngine(barrier storage.Barrier) *PolicyEngine {
	return &PolicyEngine{
		barrier: barrier,
	}
}

// policyPath returns the SecurityBarrier storage path for a named policy.
func policyPath(name string) string {
	return "sys/policies/" + name
}

// PutPolicy creates or updates an RBAC policy in encrypted storage.
func (e *PolicyEngine) PutPolicy(p *Policy) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if p == nil || p.Name == "" {
		return errors.New("policy: invalid policy or empty name")
	}

	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}

	return e.barrier.Put(policyPath(p.Name), data)
}

// GetPolicy loads a named RBAC policy from storage, returning ErrPolicyNotFound if absent.
func (e *PolicyEngine) GetPolicy(name string) (*Policy, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	data, err := e.barrier.Get(policyPath(name))
	if errors.Is(err, storage.ErrNotFound) {
		return nil, ErrPolicyNotFound
	}
	if err != nil {
		return nil, err
	}

	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("unmarshal policy: %w", err)
	}

	return &p, nil
}

// MatchPath reports whether path matches the given exact or trailing-wildcard pattern.
// Examples:
// - pattern: "v1/kv/dev/db", path: "v1/kv/dev/db" -> true (exact match)
// - pattern: "v1/kv/dev/*",  path: "v1/kv/dev/app1" -> true (prefix wildcard match)
func MatchPath(pattern, path string) bool {
	if pattern == path {
		return true
	}

	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// Evaluate checks whether the given policies authorize requestedCap on path,
// enforcing default-deny semantics with explicit CapDeny override precedence.
func (e *PolicyEngine) Evaluate(policyNames []string, path string, requestedCap string) (bool, error) {
	for _, name := range policyNames {
		if name == "root" {
			return true, nil
		}
	}

	allowed := false

	for _, name := range policyNames {
		p, err := e.GetPolicy(name)
		if errors.Is(err, ErrPolicyNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}

		for _, rule := range p.Rules {
			if MatchPath(rule.Pattern, path) {
				if slices.Contains(rule.Capabilities, CapDeny) {
					return false, nil
				}
				if slices.Contains(rule.Capabilities, requestedCap) {
					allowed = true
				}
			}
		}
	}

	return allowed, nil
}
