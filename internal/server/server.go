package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"kms/internal/core"
	"kms/internal/engine"
)

// Server exposes the core.KMS engine over HTTP/mTLS endpoints alongside
// lock-free atomic Prometheus metric counters.
type Server struct {
	kms                *core.KMS
	mux                *http.ServeMux
	totalRequests      atomic.Uint64
	authFailures       atomic.Uint64
	replayBlocked      atomic.Uint64
	totalLatencyMicros atomic.Uint64
}

// NewServer constructs a new Server and registers its HTTP route handlers.
func NewServer(k *core.KMS) *Server {
	s := &Server{
		kms: k,
		mux: http.NewServeMux(),
	}
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/ready", s.handleReady)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.HandleFunc("/v1/request", s.handleV1Request)
	return s
}

// Handler returns the http.Handler serving all registered KMS API routes.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// handleHealth responds with 200 OK to indicate process liveness regardless of seal state.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "alive",
		"state":  s.kms.State().String(),
	})
}

// handleReady reports whether the KMS is ready to serve traffic:
// returns 200 OK when Unsealed and 503 Service Unavailable when Sealed.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.kms.State() != core.Unsealed {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"ready": false, "state": "Sealed"})
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"ready": true, "state": "Unsealed"})
}

// handleMetrics authorizes the X-KMS-Token header against RBAC ("sys/metrics" read)
// and exports Prometheus text-format metrics.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("X-KMS-Token")
	if err := s.kms.Authorize(token, "sys/metrics", "read"); err != nil {
		s.authFailures.Add(1)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	unsealedVal := 0
	if s.kms.State() == core.Unsealed {
		unsealedVal = 1
	}
	fmt.Fprintf(w, "kms_unsealed %d\n", unsealedVal)
	fmt.Fprintf(w, "kms_requests_total %d\n", s.totalRequests.Load())
	fmt.Fprintf(w, "kms_auth_failures_total %d\n", s.authFailures.Load())
	fmt.Fprintf(w, "kms_replay_blocked_total %d\n", s.replayBlocked.Load())
	fmt.Fprintf(w, "kms_request_duration_microseconds_sum %d\n", s.totalLatencyMicros.Load())
}

// handleV1Request reads POST requests with a 1 MB body limit (DoS protection), forwards them
// to KMS.HandleRequest, and maps auth, replay, and seal errors to HTTP status codes (403, 409, 503).
func (s *Server) handleV1Request(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	start := time.Now()
	s.totalRequests.Add(1)
	defer func() {
		s.totalLatencyMicros.Add(uint64(time.Since(start).Microseconds()))
	}()

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB max request body (DoS / OOM protection)
	var req engine.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	resp, err := s.kms.HandleRequest(&req)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrPermissionDenied) {
			s.authFailures.Add(1)
			w.WriteHeader(http.StatusForbidden)
		} else if errors.Is(err, core.ErrReplayDetected) || errors.Is(err, core.ErrMissingNonce) {
			s.replayBlocked.Add(1)
			w.WriteHeader(http.StatusConflict)
		} else if errors.Is(err, core.ErrSealed) {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// NewServerTLSConfig builds a server TLS configuration enforcing minimum TLS 1.3
// and mandatory mutual TLS client certificate verification (RequireAndVerifyClientCert).
func NewServerTLSConfig(serverCert tls.Certificate, clientCAPool *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
}
