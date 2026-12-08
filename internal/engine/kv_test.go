package engine

import (
	"errors"
	"testing"

	"kms/internal/crypto"
	"kms/internal/storage"
)

func newTestKVEngine(t *testing.T) *KVEngine {
	t.Helper()
	mem := storage.NewMemBackend()
	kr, err := crypto.NewKeyring()
	if err != nil {
		t.Fatalf("failed to create keyring: %v", err)
	}
	barrier := storage.NewSecurityBarrier(mem, kr)
	return NewKVEngine(barrier)
}

func TestKVEngineWriteAndRead(t *testing.T) {
	kv := newTestKVEngine(t)

	path := "secret/data/postgres"
	secretData := map[string]any{
		"username": "superadmin",
		"password": "db-secret-password-99",
	}

	writeReq := &Request{
		Operation: OpWrite,
		Path:      path,
		Data:      secretData,
	}
	writeResp, err := kv.HandleRequest(writeReq)
	if err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if writeResp.Data["status"] != "written" {
		t.Fatalf("unexpected write response: %v", writeResp)
	}

	readReq := &Request{
		Operation: OpRead,
		Path:      path,
	}
	readResp, err := kv.HandleRequest(readReq)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}

	if readResp.Data["username"] != "superadmin" || readResp.Data["password"] != "db-secret-password-99" {
		t.Fatalf("read mismatch: %v", readResp.Data)
	}
}

func TestKVEngineDelete(t *testing.T) {
	kv := newTestKVEngine(t)

	path := "secret/data/temporary"
	_, _ = kv.write(path, map[string]any{"key": "value"})

	delReq := &Request{
		Operation: OpDelete,
		Path:      path,
	}
	delResp, err := kv.HandleRequest(delReq)
	if err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if delResp.Data["status"] != "deleted" {
		t.Fatalf("unexpected delete response: %v", delResp)
	}

	_, err = kv.HandleRequest(&Request{Operation: OpRead, Path: path})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestKVEngineList(t *testing.T) {
	kv := newTestKVEngine(t)

	_, _ = kv.write("secret/app1", map[string]any{"v": "1"})
	_, _ = kv.write("secret/app2", map[string]any{"v": "2"})
	_, _ = kv.write("other/app3", map[string]any{"v": "3"})

	listResp, err := kv.HandleRequest(&Request{
		Operation: OpList,
		Path:      "secret/",
	})
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}

	keysRaw, ok := listResp.Data["keys"].([]string)
	if !ok || len(keysRaw) != 2 {
		t.Fatalf("expected 2 keys, got %v", listResp.Data["keys"])
	}
}

func TestKVEngineUnsupportedOperation(t *testing.T) {
	kv := newTestKVEngine(t)

	_, err := kv.HandleRequest(&Request{
		Operation: "explode",
		Path:      "any",
	})
	if !errors.Is(err, ErrUnsupportedOp) {
		t.Fatalf("expected ErrUnsupportedOp, got %v", err)
	}
}
