package engine

import (
	"errors"
	"testing"

	"kms/internal/crypto"
	"kms/internal/storage"
)

func TestRouterMountAndRoute(t *testing.T) {
	mem := storage.NewMemBackend()
	kr, _ := crypto.NewKeyring()
	barrier := storage.NewSecurityBarrier(mem, kr)
	kv := NewKVEngine(barrier)

	router := NewRouter()

	if err := router.Mount("secret/", kv); err != nil {
		t.Fatalf("mount failed: %v", err)
	}

	writeReq := &Request{
		Operation: OpWrite,
		Path:      "secret/data/my-app",
		Data: map[string]any{
			"api_token": "token-12345",
		},
	}
	writeResp, err := router.Route(writeReq)
	if err != nil {
		t.Fatalf("route write failed: %v", err)
	}
	if writeResp.Data["status"] != "written" {
		t.Fatalf("unexpected write response: %v", writeResp)
	}

	readReq := &Request{
		Operation: OpRead,
		Path:      "secret/data/my-app",
	}
	readResp, err := router.Route(readReq)
	if err != nil {
		t.Fatalf("route read failed: %v", err)
	}
	if readResp.Data["api_token"] != "token-12345" {
		t.Fatalf("unexpected read data: %v", readResp.Data)
	}
}

func TestRouterMountValidation(t *testing.T) {
	router := NewRouter()

	if err := router.Mount("", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for empty prefix/nil engine, got %v", err)
	}
}

func TestRouterNoMatchingEngine(t *testing.T) {
	router := NewRouter()

	req := &Request{
		Operation: OpRead,
		Path:      "unregistered/path",
	}
	_, err := router.Route(req)
	if !errors.Is(err, ErrNoMatchingEngine) {
		t.Fatalf("expected ErrNoMatchingEngine, got %v", err)
	}
}

func TestRouterNilRequest(t *testing.T) {
	router := NewRouter()

	_, err := router.Route(nil)
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for nil req, got %v", err)
	}
}
