package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"kms/internal/crypto"
	"kms/internal/storage"
	"testing"
	"time"
)

// Helper returning a PKIEngine backed by an encrypted in-memory SecurityBarrier for tests.
func newTestPKIEngine(t *testing.T) *PKIEngine {
	t.Helper()
	backend := storage.NewMemBackend()
	kr, err := crypto.NewKeyring()
	if err != nil {
		t.Fatalf("new keyring failed: %v", err)
	}
	barrier := storage.NewSecurityBarrier(backend, kr)
	return NewPKIEngine(barrier)
}

func TestPKIInitAndReadCA(t *testing.T) {
	pki := newTestPKIEngine(t)

	_, err := pki.HandleRequest(&Request{
		Operation: OpRead,
		Path:      "ca",
	})
	if err == nil {
		t.Fatal("reading CA before init should have failed")
	}

	initResp, err := pki.HandleRequest(&Request{
		Operation: OpWrite,
		Path:      "init",
	})
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}

	if initResp.Data["root_cert"] == "" || initResp.Data["intermediate_cert"] == "" {
		t.Fatal("root_cert or intermediate_cert returned empty")
	}

	caResp, err := pki.HandleRequest(&Request{
		Operation: OpRead,
		Path:      "ca",
	})
	if err != nil {
		t.Fatalf("read ca failed: %v", err)
	}
	if caResp.Data["root_cert"] != initResp.Data["root_cert"] {
		t.Fatal("read root_cert does not match initialized root_cert")
	}
}

func generateTestCSR(t *testing.T, dnsName string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate csr key failed: %v", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: dnsName},
		DNSNames: []string{dnsName},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create csr failed: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
}

func TestPKISignCSRAndVerifyChain(t *testing.T) {
	pki := newTestPKIEngine(t)
	initResp, err := pki.HandleRequest(&Request{
		Operation: OpWrite,
		Path:      "init",
	})
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
	csrPEM := generateTestCSR(t, "orders.local")
	signResp, err := pki.HandleRequest(&Request{
		Operation: OpWrite,
		Path:      "sign",
		Data: map[string]any{
			"csr": csrPEM,
			"ttl": "1h",
		},
	})
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}
	leafCert, err := decodeCertPEM(signResp.Data["certificate"].(string))
	if err != nil {
		t.Fatalf("decode leaf cert failed: %v", err)
	}
	if leafCert.IsCA {
		t.Fatal("leaf cert must not be a CA")
	}
	remaining := time.Until(leafCert.NotAfter)
	if remaining <= 50*time.Minute || remaining > 61*time.Minute {
		t.Fatalf("expected ~1h validity, got %v", remaining)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(initResp.Data["root_cert"].(string)))
	intermediates := x509.NewCertPool()
	intermediates.AppendCertsFromPEM([]byte(initResp.Data["intermediate_cert"].(string)))
	_, err = leafCert.Verify(x509.VerifyOptions{
		DNSName:       "orders.local",
		Roots:         roots,
		Intermediates: intermediates,
	})
	if err != nil {
		t.Fatalf("chain verification failed: %v", err)
	}
}
