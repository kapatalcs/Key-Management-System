package storage

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func newTestBoltBackend(t *testing.T) *BoltBackend {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test_kms.db")
	b, err := NewBoltBackend(dbPath, "test_bucket")
	if err != nil {
		t.Fatalf("failed to create bolt backend: %v", err)
	}
	t.Cleanup(func() {
		_ = b.Close()
	})
	return b
}

func TestBoltBackendPutGet(t *testing.T) {
	b := newTestBoltBackend(t)

	key := "test/key1"
	val := []byte("hello-encrypted-world")

	if err := b.Put(key, val); err != nil {
		t.Fatalf("put failed: %v", err)
	}

	got, err := b.Get(key)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}

	if !bytes.Equal(got, val) {
		t.Fatalf("got %q, want %q", got, val)
	}
}

func TestBoltBackendNotFound(t *testing.T) {
	b := newTestBoltBackend(t)

	_, err := b.Get("nonexistent")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestBoltBackendDelete(t *testing.T) {
	b := newTestBoltBackend(t)

	key := "delete/me"
	val := []byte("temporary")

	if err := b.Put(key, val); err != nil {
		t.Fatalf("put failed: %v", err)
	}

	if err := b.Delete(key); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	_, err := b.Get(key)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	if err := b.Delete("nonexistent"); err != nil {
		t.Fatalf("idempotent delete failed: %v", err)
	}
}

func TestBoltBackendListPrefix(t *testing.T) {
	b := newTestBoltBackend(t)

	items := map[string][]byte{
		"secret/data/app1": []byte("v1"),
		"secret/data/app2": []byte("v2"),
		"secret/metadata":  []byte("meta"),
		"auth/token/1":     []byte("tok1"),
	}

	for k, v := range items {
		if err := b.Put(k, v); err != nil {
			t.Fatalf("put failed: %v", err)
		}
	}

	keys, err := b.List("secret/data/")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}

	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d: %v", len(keys), keys)
	}
	if keys[0] != "secret/data/app1" || keys[1] != "secret/data/app2" {
		t.Fatalf("unexpected keys: %v", keys)
	}
}

func TestBoltBackendZeroCopySafety(t *testing.T) {
	b := newTestBoltBackend(t)

	key := "safety/test"
	orig := []byte("original-bytes")
	if err := b.Put(key, orig); err != nil {
		t.Fatalf("put failed: %v", err)
	}

	got, err := b.Get(key)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}

	got[0] = 'X'

	fresh, err := b.Get(key)
	if err != nil {
		t.Fatalf("fresh get failed: %v", err)
	}
	if !bytes.Equal(fresh, orig) {
		t.Fatalf("backend was mutated in memory: got %q, want %q", fresh, orig)
	}
}

func TestBoltBackendPersistenceAcrossClose(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "persist.db")

	b1, err := NewBoltBackend(dbPath, "test_bucket")
	if err != nil {
		t.Fatalf("open 1 failed: %v", err)
	}
	key := "persist/key"
	val := []byte("persist-val")
	if err := b1.Put(key, val); err != nil {
		t.Fatalf("put failed: %v", err)
	}
	if err := b1.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	b2, err := NewBoltBackend(dbPath, "test_bucket")
	if err != nil {
		t.Fatalf("open 2 failed: %v", err)
	}
	defer b2.Close()

	got, err := b2.Get(key)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if !bytes.Equal(got, val) {
		t.Fatalf("got %q, want %q", got, val)
	}
}
