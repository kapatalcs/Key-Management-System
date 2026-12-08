package engine

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"kms/internal/storage"
)

// Barrier storage key prefixes used by ACMEEngine.
const (
	acmeAccountPrefix = "acme/accounts/"
	acmeOrderPrefix   = "acme/orders/"
)

// acmeAccount stores registered ACME client account metadata.
type acmeAccount struct {
	ID           string `json:"id"`
	PublicKeyPEM string `json:"public_key_pem"`
}

// acmeOrder stores the state of a certificate issuance order.
type acmeOrder struct {
	ID             string `json:"id"`
	AccountID      string `json:"account_id"`
	Domain         string `json:"domain"`
	ChallengeToken string `json:"challenge_token"`
	Status         string `json:"status"` // "pending", "valid", "issued"
}

// ACMEEngine implements an ACME-inspired automated certificate issuance workflow.
type ACMEEngine struct {
	barrier storage.Barrier
	pki     *PKIEngine
}

// NewACMEEngine creates a new ACMEEngine backed by the given SecurityBarrier and PKIEngine.
func NewACMEEngine(barrier storage.Barrier, pki *PKIEngine) *ACMEEngine {
	return &ACMEEngine{
		barrier: barrier,
		pki:     pki,
	}
}

// Type returns the engine type identifier.
func (a *ACMEEngine) Type() string {
	return "acme"
}

// HandleRequest dispatches incoming ACME requests to the corresponding workflow step.
func (a *ACMEEngine) HandleRequest(req *Request) (*Response, error) {
	if req == nil {
		return nil, ErrInvalidRequest
	}
	if req.Operation != OpWrite {
		return nil, ErrUnsupportedOp
	}
	switch req.Path {
	case "register":
		return a.registerAccount(req.Data)
	case "order":
		return a.createOrder(req.Data)
	case "verify":
		return a.verifyChallenge(req.Data)
	case "finalize":
		return a.finalizeOrder(req.Data)
	default:
		return nil, ErrUnsupportedOp
	}
}

// registerAccount validates the client's ECDSA public key, creates a new ACME account,
// and stores it encrypted in the SecurityBarrier.
func (a *ACMEEngine) registerAccount(data map[string]any) (*Response, error) {
	if data == nil {
		return nil, ErrInvalidRequest
	}
	pubPEM, ok := data["public_key"].(string)
	if !ok || pubPEM == "" {
		return nil, fmt.Errorf("%w: public_key is required", ErrInvalidRequest)
	}
	if _, err := parseECPublicKeyPEM(pubPEM); err != nil {
		return nil, fmt.Errorf("%w: invalid public_key: %v", ErrInvalidRequest, err)
	}
	idHex, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	acc := acmeAccount{
		ID:           "acc_" + idHex,
		PublicKeyPEM: pubPEM,
	}
	raw, err := json.Marshal(acc)
	if err != nil {
		return nil, err
	}
	if err := a.barrier.Put(acmeAccountPrefix+acc.ID, raw); err != nil {
		return nil, err
	}
	return &Response{
		Data: map[string]any{
			"account_id": acc.ID,
		},
	}, nil
}

// createOrder validates the account and target domain, creates a pending order
// with a random challenge token, and persists it in the SecurityBarrier.
func (a *ACMEEngine) createOrder(data map[string]any) (*Response, error) {
	if data == nil {
		return nil, ErrInvalidRequest
	}

	accountID, ok := data["account_id"].(string)
	if !ok || accountID == "" {
		return nil, fmt.Errorf("%w: account_id is required", ErrInvalidRequest)
	}

	domain, ok := data["domain"].(string)
	if !ok || domain == "" {
		return nil, fmt.Errorf("%w: domain is required", ErrInvalidRequest)
	}

	if _, err := a.loadAccount(accountID); err != nil {
		return nil, err
	}

	ordHex, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	challengeToken, err := randomHex(16)
	if err != nil {
		return nil, err
	}

	order := acmeOrder{
		ID:             "ord_" + ordHex,
		AccountID:      accountID,
		Domain:         domain,
		ChallengeToken: challengeToken,
		Status:         "pending",
	}

	if err := a.saveOrder(&order); err != nil {
		return nil, err
	}

	return &Response{
		Data: map[string]any{
			"order_id":        order.ID,
			"challenge_token": order.ChallengeToken,
			"status":          order.Status,
		},
	}, nil
}

// verifyChallenge verifies the client's ECDSA signature over the challenge payload
// and transitions the order status from "pending" to "valid".
func (a *ACMEEngine) verifyChallenge(data map[string]any) (*Response, error) {
	if data == nil {
		return nil, ErrInvalidRequest
	}
	orderID, ok := data["order_id"].(string)
	if !ok || orderID == "" {
		return nil, fmt.Errorf("%w: order_id is required", ErrInvalidRequest)
	}
	sigHex, ok := data["signature"].(string)
	if !ok || sigHex == "" {
		return nil, fmt.Errorf("%w: signature is required", ErrInvalidRequest)
	}
	order, err := a.loadOrder(orderID)
	if err != nil {
		return nil, err
	}
	if order.Status != "pending" {
		return nil, fmt.Errorf("%w: order is not in pending state", ErrInvalidRequest)
	}
	acc, err := a.loadAccount(order.AccountID)
	if err != nil {
		return nil, err
	}
	pubKey, err := parseECPublicKeyPEM(acc.PublicKeyPEM)
	if err != nil {
		return nil, err
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signature hex", ErrInvalidRequest)
	}
	payload := fmt.Sprintf("%s:%s", order.ChallengeToken, order.Domain)
	digest := sha256.Sum256([]byte(payload))
	if !ecdsa.VerifyASN1(pubKey, digest[:], sigBytes) {
		return nil, fmt.Errorf("%w: challenge signature verification failed", ErrInvalidRequest)
	}
	order.Status = "valid"
	if err := a.saveOrder(order); err != nil {
		return nil, err
	}
	return &Response{
		Data: map[string]any{
			"order_id": order.ID,
			"status":   order.Status,
		},
	}, nil
}

// finalizeOrder verifies that the order is "valid" and that the CSR CommonName matches
// the order domain, signs the leaf certificate via PKIEngine, and marks the order "issued".
func (a *ACMEEngine) finalizeOrder(data map[string]any) (*Response, error) {
	if data == nil {
		return nil, ErrInvalidRequest
	}
	orderID, ok := data["order_id"].(string)
	if !ok || orderID == "" {
		return nil, fmt.Errorf("%w: order_id is required", ErrInvalidRequest)
	}
	csrPEM, ok := data["csr"].(string)
	if !ok || csrPEM == "" {
		return nil, fmt.Errorf("%w: csr is required", ErrInvalidRequest)
	}
	order, err := a.loadOrder(orderID)
	if err != nil {
		return nil, err
	}
	if order.Status != "valid" {
		return nil, fmt.Errorf("%w: order is not verified (status=%s)", ErrInvalidRequest, order.Status)
	}
	csrBlock, _ := pem.Decode([]byte(csrPEM))
	if csrBlock == nil {
		return nil, fmt.Errorf("%w: invalid csr pem", ErrInvalidRequest)
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse csr: %v", ErrInvalidRequest, err)
	}
	if csr.Subject.CommonName != order.Domain {
		return nil, fmt.Errorf("%w: csr domain (%s) does not match order domain (%s)", ErrInvalidRequest, csr.Subject.CommonName, order.Domain)
	}
	resp, err := a.pki.signCSR(map[string]any{
		"csr": csrPEM,
		"ttl": data["ttl"],
	})
	if err != nil {
		return nil, err
	}
	order.Status = "issued"
	if err := a.saveOrder(order); err != nil {
		return nil, err
	}
	resp.Data["order_id"] = order.ID
	resp.Data["status"] = order.Status
	return resp, nil
}

// loadAccount retrieves an ACME account from the SecurityBarrier by ID.
func (a *ACMEEngine) loadAccount(id string) (*acmeAccount, error) {
	raw, err := a.barrier.Get(acmeAccountPrefix + id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var acc acmeAccount
	if err := json.Unmarshal(raw, &acc); err != nil {
		return nil, err
	}
	return &acc, nil
}

// loadOrder retrieves an ACME order from the SecurityBarrier by ID.
func (a *ACMEEngine) loadOrder(id string) (*acmeOrder, error) {
	raw, err := a.barrier.Get(acmeOrderPrefix + id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var ord acmeOrder
	if err := json.Unmarshal(raw, &ord); err != nil {
		return nil, err
	}
	return &ord, nil
}

// saveOrder serializes and persists an ACME order encrypted in the SecurityBarrier.
func (a *ACMEEngine) saveOrder(ord *acmeOrder) error {
	raw, err := json.Marshal(ord)
	if err != nil {
		return err
	}
	return a.barrier.Put(acmeOrderPrefix+ord.ID, raw)
}

// randomHex generates a cryptographically random hex string of the specified byte length.
func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// parseECPublicKeyPEM decodes a PEM-encoded PKIX public key into an *ecdsa.PublicKey.
func parseECPublicKeyPEM(pubPEM string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		return nil, errors.New("invalid public key pem")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("not an ecdsa public key")
	}
	return ecPub, nil
}
