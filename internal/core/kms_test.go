package core

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kms/internal/audit"
	"kms/internal/auth"
	"kms/internal/crypto"
	"kms/internal/crypto/shamir"
	"kms/internal/engine"
	"kms/internal/storage"
)

func newTestKMS(t *testing.T) (*KMS, storage.Backend) {
	t.Helper()
	b := storage.NewMemBackend()
	return New(b, newSM(t)), b
}

func newSM(t *testing.T) *shamir.ShamirManager {
	t.Helper()
	sm, err := shamir.NewShamirManager(5, 3)
	if err != nil {
		t.Fatal(err)
	}
	return sm
}

func TestInitUnsealRoundTrip(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, err := k.Init()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Unseal(shares); err != nil {
		t.Fatal(err)
	}
	es, err := k.EncryptSecret([]byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if es.KeyVersion != 1 {
		t.Fatalf("version=%d", es.KeyVersion)
	}
	pt, err := k.DecryptSecret(es)
	if err != nil || !bytes.Equal(pt, []byte("hunter2")) {
		t.Fatalf("decrypt: %v %q", err, pt)
	}
}

func TestUnsealWrongShareFailsAndStaysSealed(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	shares[1][0] ^= 0xff
	if err := k.Unseal(shares); !errors.Is(err, ErrInvalidShares) {
		t.Fatalf("want ErrInvalidShares, got %v", err)
	}
	if k.State() != Sealed {
		t.Fatal("state must stay Sealed")
	}
	if _, err := k.EncryptSecret([]byte("x")); !errors.Is(err, ErrSealed) {
		t.Fatal("must be blocked while sealed")
	}
}

func TestUnsealNotEnoughShares(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	if err := k.Unseal(shares[:2]); !errors.Is(err, ErrNotEnoughShares) {
		t.Fatalf("got %v", err)
	}
}

func TestUnsealBeforeInit(t *testing.T) {
	k, _ := newTestKMS(t)
	dummy := [][]byte{make([]byte, 33), make([]byte, 33), make([]byte, 33)}
	if err := k.Unseal(dummy); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("got %v", err)
	}
}

func TestInitTwiceRejected(t *testing.T) {
	k, _ := newTestKMS(t)
	if _, err := k.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Init(); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("got %v", err)
	}
}

func TestUnsealTwiceRejected(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	_ = k.Unseal(shares)
	if err := k.Unseal(shares); !errors.Is(err, ErrAlreadyUnsealed) {
		t.Fatalf("got %v", err)
	}
}

func TestSealZeroesKeyring(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	_ = k.Unseal(shares)
	_, kek := k.keyring.Active()
	k.Seal()
	if !bytes.Equal(kek, make([]byte, crypto.KeySize)) {
		t.Fatal("KEK not zeroed on Seal")
	}
	if k.State() != Sealed || k.keyring != nil {
		t.Fatal("not sealed")
	}
}

func TestRestartUnsealsFromPersistedKeyring(t *testing.T) {
	k1, b := newTestKMS(t)
	shares, _ := k1.Init()
	_ = k1.Unseal(shares)
	es, _ := k1.EncryptSecret([]byte("persist me"))

	k2 := New(b, newSM(t))
	if err := k2.Unseal(shares); err != nil {
		t.Fatal(err)
	}
	pt, err := k2.DecryptSecret(es)
	if err != nil || string(pt) != "persist me" {
		t.Fatalf("%v %q", err, pt)
	}
}

func TestOldVersionStillDecryptsAfterRotate(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	_ = k.Unseal(shares)
	old, _ := k.EncryptSecret([]byte("v1 data"))

	if _, err := k.keyring.Rotate(); err != nil {
		t.Fatal(err)
	}
	fresh, _ := k.EncryptSecret([]byte("v2 data"))
	if old.KeyVersion != 1 || fresh.KeyVersion != 2 {
		t.Fatalf("versions %d %d", old.KeyVersion, fresh.KeyVersion)
	}
	for _, es := range []*EncryptedSecret{old, fresh} {
		if _, err := k.DecryptSecret(es); err != nil {
			t.Fatalf("v%d: %v", es.KeyVersion, err)
		}
	}
}

func TestWrappedDEKBoundToVersion(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	_ = k.Unseal(shares)
	es, _ := k.EncryptSecret([]byte("x"))
	_, _ = k.keyring.Rotate()
	es.KeyVersion = 2
	if _, err := k.DecryptSecret(es); err == nil {
		t.Fatal("tampered version must fail")
	}
}

func TestUnsealWithAnyThreeOfFive(t *testing.T) {
	k, b := newTestKMS(t)
	shares, _ := k.Init()
	for i := 0; i < 5; i++ {
		for j := i + 1; j < 5; j++ {
			for l := j + 1; l < 5; l++ {
				k2 := New(b, newSM(t))
				if err := k2.Unseal([][]byte{shares[i], shares[j], shares[l]}); err != nil {
					t.Fatalf("combo %d,%d,%d: %v", i, j, l, err)
				}
			}
		}
	}
}

func TestHandleSealedRequest(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, err := k.Init()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Unseal(shares); err != nil {
		t.Fatal(err)
	}

	token, _, err := k.CreateToken([]string{"root"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	_, err = k.HandleRequest(&engine.Request{
		Token:     token,
		Operation: engine.OpWrite,
		Path:      "v1/kv/my-secret",
		Data:      map[string]any{"password": "yusuf123"},
	})
	if err != nil {
		t.Fatal(err)
	}

	k.Seal()

	_, err = k.HandleRequest(&engine.Request{
		Token:     token,
		Operation: engine.OpRead,
		Path:      "v1/kv/my-secret",
	})

	if !errors.Is(err, ErrSealed) {
		t.Fatalf("beklenen hata ErrSealed, ama gelen: %v", err)
	}
}

func TestHandleRequestUnauthorized(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	_ = k.Unseal(shares)

	_, err := k.HandleRequest(&engine.Request{
		Operation: engine.OpRead,
		Path:      "v1/kv/anything",
	})
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
}

func TestHandleRequestPermissionDenied(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, _ := k.Init()
	_ = k.Unseal(shares)

	devPolicy := &auth.Policy{
		Name: "dev-only",
		Rules: []auth.PathRule{
			{
				Pattern:      "v1/kv/dev/*",
				Capabilities: []string{auth.CapRead, auth.CapCreate},
			},
		},
	}
	if err := k.PutPolicy(devPolicy); err != nil {
		t.Fatalf("put policy failed: %v", err)
	}

	devToken, _, err := k.CreateToken([]string{"dev-only"}, time.Hour)
	if err != nil {
		t.Fatalf("create token failed: %v", err)
	}

	_, err = k.HandleRequest(&engine.Request{
		Token:     devToken,
		Operation: engine.OpWrite,
		Path:      "v1/kv/dev/app",
		Data:      map[string]any{"secret": "val"},
	})
	if err != nil {
		t.Fatalf("expected write to succeed, got %v", err)
	}

	_, err = k.HandleRequest(&engine.Request{
		Token:     devToken,
		Operation: engine.OpWrite,
		Path:      "v1/kv/prod/app",
		Data:      map[string]any{"secret": "val"},
	})
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
}

func TestKMSAuditIntegration(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := audit.NewFileLogger(auditPath)
	if err != nil {
		t.Fatalf("new audit logger failed: %v", err)
	}
	defer logger.Close()

	k, _ := newTestKMS(t)
	k.SetAuditLogger(logger)

	shares, _ := k.Init()
	if err := k.Unseal(shares); err != nil {
		t.Fatalf("unseal failed: %v", err)
	}

	rootToken, _, err := k.CreateToken([]string{"root"}, time.Hour)
	if err != nil {
		t.Fatalf("create token failed: %v", err)
	}

	_, err = k.HandleRequest(&engine.Request{
		Token:     rootToken,
		Operation: engine.OpWrite,
		Path:      "v1/kv/super-secret",
		Data:      map[string]any{"api_key": "PLAIN_SECRET_VALUE_999"},
	})
	if err != nil {
		t.Fatalf("write failed: %v", err)
	}

	_, _ = k.HandleRequest(&engine.Request{
		Token:     "s.invalidtoken123",
		Operation: engine.OpRead,
		Path:      "v1/kv/super-secret",
	})

	k.Seal()

	if err := audit.VerifyChain(auditPath); err != nil {
		t.Fatalf("audit chain verification failed: %v", err)
	}

	rawLog, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log failed: %v", err)
	}
	logContent := string(rawLog)
	if strings.Contains(logContent, "PLAIN_SECRET_VALUE_999") {
		t.Fatal("SECURITY LEAK: plaintext secret value found in audit log!")
	}
	if strings.Contains(logContent, rootToken) {
		t.Fatal("SECURITY LEAK: raw token found in audit log!")
	}
}

func TestRotateAndRewrapPersistence(t *testing.T) {
	k1, b := newTestKMS(t)
	shares, err := k1.Init()

	if err != nil {
		t.Fatal(err)
	}

	if err := k1.Unseal(shares); err != nil {
		t.Fatal(err)
	}

	oldsecret, err := k1.EncryptSecret([]byte("cok-gizli-veri"))
	if err != nil {
		t.Fatal(err)
	}

	if oldsecret.KeyVersion != 1 {
		t.Fatalf("expected version 1, got: %d", oldsecret.KeyVersion)
	}

	newver, err := k1.RotateKey()
	if err != nil {
		t.Fatal(err)
	}
	if newver != 2 {
		t.Fatalf("expected version 2, got: %d", newver)
	}

	newsecret, err := k1.RewrapSecret(oldsecret)

	if err != nil {
		t.Fatal(err)
	}

	if newsecret.KeyVersion != 2 {
		t.Fatalf("expected version 2, got: %d", newsecret.KeyVersion)
	}

	if !bytes.Equal(oldsecret.Ciphertext, newsecret.Ciphertext) {
		t.Fatal("Ciphertext must not change during rewrap")
	}
	k2 := New(b, newSM(t))
	if err := k2.Unseal(shares); err != nil {
		t.Fatal(err)
	}
	pt, err := k2.DecryptSecret(newsecret)
	if err != nil || string(pt) != "cok-gizli-veri" {
		t.Fatalf("decrypt failed: %v, data: %s", err, pt)
	}
}

func TestConcurrentIOAndRotation(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, err := k.Init()

	if err != nil {
		t.Fatal(err)
	}

	if err := k.Unseal(shares); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				es, err := k.EncryptSecret([]byte("es-zamanli-veri"))
				if err != nil {
					t.Errorf("Encrypt failed: %v", err)
					return
				}
				rewrapped, err := k.RewrapSecret(es)
				if err != nil {
					t.Errorf("Rewrap failed: %v", err)
					return
				}
				plain, err := k.DecryptSecret(rewrapped)
				if err != nil {
					t.Errorf("Decrypt failed: %v", err)
					return
				}
				if string(plain) != "es-zamanli-veri" {
					t.Errorf("data corrupted: %s", string(plain))
					return
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			if _, err := k.RotateKey(); err != nil {
				t.Errorf("RotateKey failed: %v", err)
				return
			}
		}
	}()

	wg.Wait()

}

func TestDisasterRecoveryBackupRestoreAndUnseal(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "orig.db")
	backupPath := filepath.Join(dir, "backup.db")
	restoredPath := filepath.Join(dir, "restored.db")

	b1, err := storage.NewBoltBackend(origPath, "kms_vault")
	if err != nil {
		t.Fatal(err)
	}
	k1 := New(b1, newSM(t))
	shares, err := k1.Init()
	if err != nil {
		t.Fatal(err)
	}
	if err := k1.Unseal(shares); err != nil {
		t.Fatal(err)
	}

	rootToken, _, err := k1.CreateToken([]string{"root"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, err = k1.HandleRequest(&engine.Request{
		Token:     rootToken,
		Operation: engine.OpWrite,
		Path:      "v1/kv/prod",
		Data:      map[string]any{"db_pass": "felaket-kurtarma-123"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := b1.BackupToFile(backupPath); err != nil {
		t.Fatal(err)
	}
	k1.Seal()
	if err := b1.Close(); err != nil {
		t.Fatal(err)
	}

	b2, err := storage.RestoreBoltBackend(backupPath, restoredPath, "kms_vault")
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()

	k2 := New(b2, newSM(t))
	if err := k2.Unseal(shares); err != nil {
		t.Fatalf("Unseal after restore failed: %v", err)
	}

	resp, err := k2.HandleRequest(&engine.Request{
		Token:     rootToken,
		Operation: engine.OpRead,
		Path:      "v1/kv/prod",
	})
	if err != nil {
		t.Fatalf("read after restore failed: %v", err)
	}
	if resp.Data["db_pass"] != "felaket-kurtarma-123" {
		t.Fatalf("expected 'felaket-kurtarma-123', got: %v", resp.Data["db_pass"])
	}
}

func TestReplayAttackSimulation(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, err := k.Init()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Unseal(shares); err != nil {
		t.Fatal(err)
	}
	k.SetRequireNonce(true)
	rootToken, _, err := k.CreateToken([]string{"root"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, err = k.HandleRequest(&engine.Request{
		Nonce:     "",
		Token:     rootToken,
		Operation: engine.OpWrite,
		Path:      "v1/kv/transfer",
		Data:      map[string]any{"amount": "1000"},
	})
	if !errors.Is(err, ErrMissingNonce) {
		t.Fatalf("expected ErrMissingNonce, got: %v", err)
	}
	validReq := &engine.Request{
		Nonce:     "nonce-001",
		Token:     rootToken,
		Operation: engine.OpWrite,
		Path:      "v1/kv/transfer",
		Data:      map[string]any{"amount": "1000"},
	}
	if _, err := k.HandleRequest(validReq); err != nil {
		t.Fatalf("first valid request failed: %v", err)
	}
	if _, err := k.HandleRequest(validReq); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("replay attack should have been blocked (ErrReplayDetected), got: %v", err)
	}
}
func TestUnsealBypassSimulations(t *testing.T) {
	k, _ := newTestKMS(t)
	shares, err := k.Init()
	if err != nil {
		t.Fatal(err)
	}
	dupShares := [][]byte{shares[0], shares[0], shares[0]}
	if err := k.Unseal(dupShares); err == nil {
		t.Fatal("SECURITY BREACH: Unseal bypassed with duplicate shares!")
	}
	if k.State() != Sealed {
		t.Fatal("KMS must remain Sealed after a failed Unseal")
	}
	if err := k.Unseal(shares[:3]); err != nil {
		t.Fatal(err)
	}
	rootToken, _, err := k.CreateToken([]string{"root"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	es, err := k.EncryptSecret([]byte("gizli"))
	if err != nil {
		t.Fatal(err)
	}
	k.Seal()
	if _, err := k.HandleRequest(&engine.Request{
		Token:     rootToken,
		Operation: engine.OpRead,
		Path:      "v1/kv/test",
	}); !errors.Is(err, ErrSealed) {
		t.Fatalf("HandleRequest should be rejected while Sealed, got: %v", err)
	}
	if _, err := k.RotateKey(); !errors.Is(err, ErrSealed) {
		t.Fatalf("RotateKey should be rejected while Sealed, got: %v", err)
	}
	if _, err := k.RewrapSecret(es); !errors.Is(err, ErrSealed) {
		t.Fatalf("RewrapSecret should be rejected while Sealed, got: %v", err)
	}
}

func BenchmarkEncryptDecryptSecret(b *testing.B) {
	sm, _ := shamir.NewShamirManager(5, 3)
	k := New(storage.NewMemBackend(), sm)
	shares, _ := k.Init()
	_ = k.Unseal(shares[:3])
	payload := []byte("benchmark-secret-payload-32bytes")
	for b.Loop() {
		es, err := k.EncryptSecret(payload)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := k.DecryptSecret(es); err != nil {
			b.Fatal(err)
		}
	}
}
func BenchmarkRewrapSecret(b *testing.B) {
	sm, _ := shamir.NewShamirManager(5, 3)
	k := New(storage.NewMemBackend(), sm)
	shares, _ := k.Init()
	_ = k.Unseal(shares[:3])
	es, _ := k.EncryptSecret([]byte("benchmark-secret-payload-32bytes"))
	_, _ = k.RotateKey()
	for b.Loop() {
		if _, err := k.RewrapSecret(es); err != nil {
			b.Fatal(err)
		}
	}
}
