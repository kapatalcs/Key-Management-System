package engine

import (
	"encoding/json"
	"errors"
	"fmt"

	"kms/internal/storage"
)

// KVEngine implements the Engine interface for encrypted key-value secret storage.
type KVEngine struct {
	barrier storage.Barrier
}

// NewKVEngine creates a new KVEngine backed by the given SecurityBarrier.
func NewKVEngine(barrier storage.Barrier) *KVEngine {
	return &KVEngine{
		barrier: barrier,
	}
}

// Type returns the engine type identifier.
func (k *KVEngine) Type() string {
	return "kv"
}

// HandleRequest dispatches incoming requests to the corresponding KV operation.
func (k *KVEngine) HandleRequest(req *Request) (*Response, error) {
	if req == nil {
		return nil, ErrInvalidRequest
	}

	switch req.Operation {
	case OpRead:
		return k.read(req.Path)
	case OpWrite:
		return k.write(req.Path, req.Data)
	case OpDelete:
		return k.delete(req.Path)
	case OpList:
		return k.list(req.Path)
	default:
		return nil, ErrUnsupportedOp
	}
}

// write serializes data to JSON and writes it to the SecurityBarrier for encrypted storage.
func (k *KVEngine) write(path string, data map[string]any) (*Response, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: path cannot be empty", ErrInvalidRequest)
	}
	if data == nil {
		return nil, fmt.Errorf("%w: data cannot be nil", ErrInvalidRequest)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("kv marshal: %w", err)
	}

	if err := k.barrier.Put(path, raw); err != nil {
		return nil, err
	}

	return &Response{
		Data: map[string]any{
			"status": "written",
		},
	}, nil
}

// read retrieves the encrypted value at path from the SecurityBarrier,
// unmarshals it from JSON, and returns it as a Response.
func (k *KVEngine) read(path string) (*Response, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: path cannot be empty", ErrInvalidRequest)
	}

	raw, err := k.barrier.Get(path)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("kv unmarshal: %w", err)
	}

	return &Response{
		Data: data,
	}, nil
}

// delete removes the secret stored at path and returns a confirmation response.
func (k *KVEngine) delete(path string) (*Response, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: path cannot be empty", ErrInvalidRequest)
	}

	if err := k.barrier.Delete(path); err != nil {
		return nil, err
	}

	return &Response{
		Data: map[string]any{
			"status": "deleted",
		},
	}, nil
}

// list returns all secret paths starting with the given prefix.
func (k *KVEngine) list(prefix string) (*Response, error) {
	keys, err := k.barrier.List(prefix)
	if err != nil {
		return nil, err
	}

	return &Response{
		Data: map[string]any{
			"keys": keys,
		},
	}, nil
}
