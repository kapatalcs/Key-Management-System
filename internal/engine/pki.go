package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"kms/internal/crypto"
	"kms/internal/storage"
	"math/big"
	"time"
)

// caBundlePath is the barrier storage path for the encrypted CA certificate and key bundle.
const caBundlePath = "pki/ca_bundle"

// caBundle stores the Root and Intermediate CA certificates and private keys encrypted inside the Barrier.
type caBundle struct {
	RootCertPEM         string `json:"root_cert_pem"`
	RootKeyPEM          string `json:"root_key_pem"`
	IntermediateCertPEM string `json:"intermediate_cert_pem"`
	IntermediateKeyPEM  string `json:"intermediate_key_pem"`
}

// PKIEngine is the secret engine responsible for CA management and leaf certificate issuance.
type PKIEngine struct {
	barrier storage.Barrier
}

// NewPKIEngine creates a new PKIEngine backed by the given SecurityBarrier.
func NewPKIEngine(barrier storage.Barrier) *PKIEngine {
	return &PKIEngine{barrier: barrier}
}

// Type returns the engine type identifier.
func (p *PKIEngine) Type() string {
	return "pki"
}

// HandleRequest dispatches incoming PKI requests based on path and operation.
func (p *PKIEngine) HandleRequest(req *Request) (*Response, error) {
	if req == nil {
		return nil, ErrInvalidRequest
	}

	switch {
	case req.Path == "init" && req.Operation == OpWrite:
		return p.initCA()
	case req.Path == "ca" && req.Operation == OpRead:
		return p.readCA()
	case req.Path == "sign" && req.Operation == OpWrite:
		return p.signCSR(req.Data)
	default:
		return nil, ErrUnsupportedOp
	}
}

// initCA generates a Root CA and a Root-signed Intermediate CA key pair and certificate,
// stores them encrypted in the barrier, and returns the certificates in PEM format.
func (p *PKIEngine) initCA() (*Response, error) {
	now := time.Now().UTC()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: generate root key: %w", err)
	}
	rootSerial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          rootSerial,
		Subject:               pkix.Name{CommonName: "KMS Root CA", Organization: []string{"KMS"}},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("pki: create root cert: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: generate intermediate key: %w", err)
	}
	interSerial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          interSerial,
		Subject:               pkix.Name{CommonName: "KMS Intermediate CA", Organization: []string{"KMS"}},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(3 * 365 * 24 * time.Hour), // 3 years
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true, // Cannot issue subordinate CAs; leaf certificates only
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("pki: create intermediate cert: %w", err)
	}

	rootKeyPEM, err := encodeECKeyPEM(rootKey)
	if err != nil {
		return nil, err
	}
	interKeyPEM, err := encodeECKeyPEM(interKey)
	if err != nil {
		return nil, err
	}

	bundle := caBundle{
		RootCertPEM:         encodeCertPEM(rootDER),
		RootKeyPEM:          rootKeyPEM,
		IntermediateCertPEM: encodeCertPEM(interDER),
		IntermediateKeyPEM:  interKeyPEM,
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	defer crypto.SecureZero(raw)
	if err := p.barrier.Put(caBundlePath, raw); err != nil {
		return nil, err
	}

	return &Response{
		Data: map[string]any{
			"root_cert":         bundle.RootCertPEM,
			"intermediate_cert": bundle.IntermediateCertPEM,
		},
	}, nil
}

// readCA loads the Root and Intermediate CA certificates and returns them in PEM format.
func (p *PKIEngine) readCA() (*Response, error) {
	bundle, err := p.loadBundle()
	if err != nil {
		return nil, err
	}
	return &Response{
		Data: map[string]any{
			"root_cert":         bundle.RootCertPEM,
			"intermediate_cert": bundle.IntermediateCertPEM,
		},
	}, nil
}

// loadBundle retrieves and decodes the encrypted caBundle from the barrier.
func (p *PKIEngine) loadBundle() (*caBundle, error) {
	raw, err := p.barrier.Get(caBundlePath)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer crypto.SecureZero(raw)
	var bundle caBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

// randomSerial generates a cryptographically random 128-bit certificate serial number.
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// encodeCertPEM encodes a DER-formatted X.509 certificate into PEM format.
func encodeCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// encodeECKeyPEM marshals an ECDSA private key to DER and encodes it into PEM format.
func encodeECKeyPEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

// signCSR verifies the signature on a client-supplied CSR, enforces TTL bounds against the
// Intermediate CA lifetime, and signs a short-lived leaf certificate (IsCA: false).
func (p *PKIEngine) signCSR(data map[string]any) (*Response, error) {
	if data == nil {
		return nil, ErrInvalidRequest
	}
	csrPEM, ok := data["csr"].(string)
	if !ok || csrPEM == "" {
		return nil, fmt.Errorf("%w: csr is required", ErrInvalidRequest)
	}
	ttl := 24 * time.Hour
	if ttlStr, ok := data["ttl"].(string); ok && ttlStr != "" {
		parsedTTL, err := time.ParseDuration(ttlStr)
		if err != nil || parsedTTL <= 0 {
			return nil, fmt.Errorf("%w: invalid ttl", ErrInvalidRequest)
		}
		ttl = parsedTTL
	}
	csrBlock, _ := pem.Decode([]byte(csrPEM))
	if csrBlock == nil {
		return nil, fmt.Errorf("%w: invalid csr pem", ErrInvalidRequest)
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse csr: %v", ErrInvalidRequest, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: invalid csr signature: %v", ErrInvalidRequest, err)
	}
	bundle, err := p.loadBundle()
	if err != nil {
		return nil, err
	}
	interCert, err := decodeCertPEM(bundle.IntermediateCertPEM)
	if err != nil {
		return nil, err
	}
	interKey, err := decodeECKeyPEM(bundle.IntermediateKeyPEM)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(ttl)
	if notAfter.After(interCert.NotAfter) {
		return nil, fmt.Errorf("%w: requested ttl exceeds intermediate CA validity", ErrInvalidRequest)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, csr.PublicKey, interKey)
	if err != nil {
		return nil, fmt.Errorf("pki: sign leaf cert: %w", err)
	}
	leafPEM := encodeCertPEM(leafDER)
	return &Response{
		Data: map[string]any{
			"certificate": leafPEM,
			"issuing_ca":  bundle.IntermediateCertPEM,
			"ca_chain":    bundle.IntermediateCertPEM + bundle.RootCertPEM,
		},
	}, nil
}

// decodeCertPEM decodes a PEM-encoded X.509 certificate into an *x509.Certificate.
func decodeCertPEM(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, errors.New("pki: invalid cert pem")
	}
	return x509.ParseCertificate(block.Bytes)
}

// decodeECKeyPEM decodes a PEM-encoded ECDSA private key into an *ecdsa.PrivateKey.
func decodeECKeyPEM(keyPEM string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("pki: invalid key pem")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}
