package engine

import (
	"errors"
	"strings"
	"sync"
)

// Standard errors returned during engine mounting and request routing.
var (
	ErrPrefixAlreadyMounted = errors.New("router: prefix already mounted")
	ErrNoMatchingEngine     = errors.New("router: no engine mounted for path")
)

// Router dispatches incoming requests to the appropriate Engine based on path prefix.
type Router struct {
	mu      sync.RWMutex
	engines map[string]Engine // e.g., "secret/" -> KVEngine
}

// NewRouter creates a new Router instance.
func NewRouter() *Router {
	return &Router{
		engines: make(map[string]Engine),
	}
}

// Mount binds a path prefix (e.g., "secret/") to a secret engine.
func (r *Router) Mount(prefix string, engine Engine) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if prefix == "" || engine == nil {
		return ErrInvalidRequest
	}
	if _, exists := r.engines[prefix]; exists {
		return ErrPrefixAlreadyMounted
	}

	r.engines[prefix] = engine

	return nil
}

// Route inspects the request Path and invokes HandleRequest on the engine
// matching the longest mounted prefix (Longest-Prefix Match).
func (r *Router) Route(req *Request) (*Response, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if req == nil {
		return nil, ErrInvalidRequest
	}

	var (
		bestPrefix string
		bestEngine Engine
	)
	for prefix, eng := range r.engines {
		if strings.HasPrefix(req.Path, prefix) && len(prefix) > len(bestPrefix) {
			bestPrefix = prefix
			bestEngine = eng
		}
	}
	if bestEngine != nil {
		subPath := strings.TrimPrefix(req.Path, bestPrefix)
		subReq := &Request{
			Nonce:     req.Nonce,
			Token:     req.Token,
			Operation: req.Operation,
			Path:      subPath,
			Data:      req.Data,
		}
		return bestEngine.HandleRequest(subReq)
	}

	return nil, ErrNoMatchingEngine
}
