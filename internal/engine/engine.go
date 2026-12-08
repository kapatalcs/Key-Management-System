package engine

import "errors"

// Standard errors returned by the Secret Engine layer.
var (
	ErrNotFound       = errors.New("engine: secret not found")
	ErrInvalidRequest = errors.New("engine: invalid request")
	ErrUnsupportedOp  = errors.New("engine: unsupported operation")
)

// Operation specifies the action to perform within a secret engine.
type Operation string

// Core operation types supported by secret engines.
const (
	OpRead   Operation = "read"
	OpWrite  Operation = "write"
	OpDelete Operation = "delete"
	OpList   Operation = "list"
)

// Request carries the payload and metadata routed to a Secret Engine.
type Request struct {
	Nonce     string         `json:"nonce,omitempty"`
	Token     string         `json:"token,omitempty"`
	Operation Operation      `json:"operation"`
	Path      string         `json:"path"`
	Data      map[string]any `json:"data,omitempty"`
}

// Response holds the data returned by a Secret Engine.
type Response struct {
	Data map[string]any `json:"data,omitempty"`
}

// Engine is the common interface implemented by all KMS secret engines.
type Engine interface {
	Type() string
	HandleRequest(req *Request) (*Response, error)
}
