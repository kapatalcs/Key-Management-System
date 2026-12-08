package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"kms/internal/crypto"
	"kms/internal/engine"
)

// NewClientTLSConfig builds a TLS 1.3 mTLS client configuration using the provided
// client X.509 certificate and trusted server CA pool.
func NewClientTLSConfig(clientCert tls.Certificate, serverCAPool *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      serverCAPool,
	}
}

// Client holds connection settings and credentials for interacting with the KMS mTLS API.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// NewClient constructs a new KMS HTTP/mTLS Client.
func NewClient(baseURL, token string, tlsCfg *tls.Config) *Client {
	return &Client{
		baseURL: baseURL,
		token:   token,
		httpClient: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
	}
}

// DoRequest generates a unique replay-protection Nonce, sends the request over mTLS
// to the /v1/request endpoint, and returns the decoded KMS response.
func (c *Client) DoRequest(op engine.Operation, path string, data map[string]any) (*engine.Response, error) {
	nonceBytes, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	reqPayload := engine.Request{
		Nonce:     hex.EncodeToString(nonceBytes[:16]),
		Token:     c.token,
		Operation: op,
		Path:      path,
		Data:      data,
	}
	body, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Post(c.baseURL+"/v1/request", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("kms api error (status %d): %s", resp.StatusCode, string(rawErr))
	}

	var kmsResp engine.Response
	if err := json.NewDecoder(resp.Body).Decode(&kmsResp); err != nil {
		return nil, err
	}
	return &kmsResp, nil
}

// GetMetrics authenticates via the X-KMS-Token header (RBAC) and fetches
// Prometheus metrics from the /metrics endpoint.
func (c *Client) GetMetrics() (string, error) {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+"/metrics", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-KMS-Token", c.token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("metrics error (status %d): %s", resp.StatusCode, string(raw))
	}
	return string(raw), nil
}
