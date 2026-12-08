package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"kms/internal/crypto"
	"kms/internal/storage"
	"testing"
)

func newTestACMEEngine(t *testing.T) *ACMEEngine {
	t.Helper()
	backend := storage.NewMemBackend()
	kr, err := crypto.NewKeyring()
	if err != nil {
		t.Fatalf("new keyring failed: %v", err)
	}
	barrier := storage.NewSecurityBarrier(backend, kr)
	pki := NewPKIEngine(barrier)
	if _, err := pki.HandleRequest(&Request{Operation: OpWrite, Path: "init"}); err != nil {
		t.Fatalf("pki init failed: %v", err)
	}
	return NewACMEEngine(barrier, pki)
}

func TestACMEEndToEndIssuance(t *testing.T) {
	acme := newTestACMEEngine(t)

	accKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate account key failed: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&accKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key failed: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	regResp, err := acme.HandleRequest(&Request{
		Operation: OpWrite,
		Path:      "register",
		Data: map[string]any{
			"public_key": pubPEM,
		},
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	accountID := regResp.Data["account_id"].(string)
	if accountID == "" {
		t.Fatal("account_id returned empty")
	}

	orderResp, err := acme.HandleRequest(&Request{
		Operation: OpWrite,
		Path:      "order",
		Data: map[string]any{
			"account_id": accountID,
			"domain":     "orders.local",
		},
	})
	if err != nil {
		t.Fatalf("order failed: %v", err)
	}

	orderID := orderResp.Data["order_id"].(string)
	challengeToken := orderResp.Data["challenge_token"].(string)
	if orderID == "" || challengeToken == "" {
		t.Fatal("order_id or challenge_token returned empty")
	}
	if orderResp.Data["status"] != "pending" {
		t.Fatalf("expected status 'pending', got: %v", orderResp.Data["status"])
	}

	payload := fmt.Sprintf("%s:%s", challengeToken, "orders.local")
	digest := sha256.Sum256([]byte(payload))
	sigBytes, err := ecdsa.SignASN1(rand.Reader, accKey, digest[:])
	if err != nil {
		t.Fatalf("sign challenge failed: %v", err)
	}

	verifyResp, err := acme.HandleRequest(&Request{
		Operation: OpWrite,
		Path:      "verify",
		Data: map[string]any{
			"order_id":  orderID,
			"signature": hex.EncodeToString(sigBytes),
		},
	})
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if verifyResp.Data["status"] != "valid" {
		t.Fatalf("expected status 'valid', got: %v", verifyResp.Data["status"])
	}

	csrPEM := generateTestCSR(t, "orders.local")
	finalResp, err := acme.HandleRequest(&Request{
		Operation: OpWrite,
		Path:      "finalize",
		Data: map[string]any{
			"order_id": orderID,
			"csr":      csrPEM,
			"ttl":      "1h",
		},
	})
	if err != nil {
		t.Fatalf("finalize failed: %v", err)
	}
	if finalResp.Data["status"] != "issued" {
		t.Fatalf("expected status 'issued', got: %v", finalResp.Data["status"])
	}
	leafCert, err := decodeCertPEM(finalResp.Data["certificate"].(string))
	if err != nil {
		t.Fatalf("decode cert failed: %v", err)
	}
	if leafCert.Subject.CommonName != "orders.local" {
		t.Fatalf("expected CommonName 'orders.local', got: %s", leafCert.Subject.CommonName)
	}

}
