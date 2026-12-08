package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kms/internal/auth"
	"kms/internal/core"
	"kms/internal/crypto/shamir"
	"kms/internal/engine"
	"kms/internal/storage"
)

func TestMTLSServerEndpointsAndRBAC(t *testing.T) {
	sm, err := shamir.NewShamirManager(5, 3)
	if err != nil {
		t.Fatal(err)
	}
	k := core.New(storage.NewMemBackend(), sm)
	k.SetRequireNonce(true)

	shares, err := k.Init()
	if err != nil {
		t.Fatal(err)
	}

	caPool, serverCert, clientCert := generateTestMTLSCerts(t)

	srv := NewServer(k)
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = NewServerTLSConfig(serverCert, caPool)
	ts.StartTLS()
	defer ts.Close()

	mtlsClientCfg := NewClientTLSConfig(clientCert, caPool)
	rawHTTP := &http.Client{
		Transport: &http.Transport{TLSClientConfig: mtlsClientCfg},
	}

	respHealth, err := rawHTTP.Get(ts.URL + "/health")
	if err != nil || respHealth.StatusCode != http.StatusOK {
		t.Fatalf("/health should return 200, err=%v", err)
	}
	respHealth.Body.Close()

	respReady, err := rawHTTP.Get(ts.URL + "/ready")
	if err != nil || respReady.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/ready should return 503 while Sealed, status=%d", respReady.StatusCode)
	}
	respReady.Body.Close()

	noCertHTTP := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13},
		},
	}
	if _, err := noCertHTTP.Get(ts.URL + "/health"); err == nil {
		t.Fatal("mTLS violation: connection without client certificate should have been rejected!")
	}

	if err := k.Unseal(shares[:3]); err != nil {
		t.Fatal(err)
	}
	respReady2, err := rawHTTP.Get(ts.URL + "/ready")
	if err != nil || respReady2.StatusCode != http.StatusOK {
		t.Fatalf("/ready should return 200 after Unseal, status=%d", respReady2.StatusCode)
	}
	respReady2.Body.Close()

	rootToken, _, err := k.CreateToken([]string{"root"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.PutPolicy(&auth.Policy{
		Name:  "dev",
		Rules: []auth.PathRule{{Pattern: "v1/kv/dev/*", Capabilities: []string{"create", "read"}}},
	}); err != nil {
		t.Fatal(err)
	}
	devToken, _, err := k.CreateToken([]string{"dev"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	rootClient := NewClient(ts.URL, rootToken, mtlsClientCfg)
	if _, err := rootClient.DoRequest(engine.OpWrite, "v1/kv/prod", map[string]any{"api_key": "mtls-secret-999"}); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	readResp, err := rootClient.DoRequest(engine.OpRead, "v1/kv/prod", nil)
	if err != nil || readResp.Data["api_key"] != "mtls-secret-999" {
		t.Fatalf("client read failed: %v, data=%v", err, readResp)
	}

	devClient := NewClient(ts.URL, devToken, mtlsClientCfg)
	if _, err := devClient.GetMetrics(); err == nil {
		t.Fatal("RBAC violation: dev-role token should not be allowed to read /metrics!")
	}

	metricsText, err := rootClient.GetMetrics()
	if err != nil {
		t.Fatalf("root client GetMetrics failed: %v", err)
	}
	if !strings.Contains(metricsText, "kms_requests_total 2") || !strings.Contains(metricsText, "kms_auth_failures_total 1") {
		t.Fatalf("expected metrics not found:\n%s", metricsText)
	}
}

func generateTestMTLSCerts(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "KMS mTLS Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	makeLeaf := func(cn string, isServer bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		eku := x509.ExtKeyUsageClientAuth
		if isServer {
			eku = x509.ExtKeyUsageServerAuth
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: cn},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"localhost"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}
	}

	return pool, makeLeaf("kms-server", true), makeLeaf("kms-client", false)
}
