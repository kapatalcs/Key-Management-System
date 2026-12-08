package storage

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// ErrNotFound is returned when the requested key does not exist in storage.
var ErrNotFound = errors.New("storage: not found")

// Backend is the low-level raw key-value storage contract for the KMS. It only ever handles ciphertext.
type Backend interface {
	Put(key string, value []byte) error
	Get(key string) ([]byte, error)
	Delete(key string) error
	List(prefix string) ([]string, error)
}

// MemBackend is an in-memory Backend implementation used for testing.
type MemBackend struct {
	mu sync.RWMutex
	m  map[string][]byte
}

// NewMemBackend creates a new empty MemBackend instance.
func NewMemBackend() *MemBackend { return &MemBackend{m: map[string][]byte{}} }

// Put stores a defensive copy of the key-value pair in memory.
func (b *MemBackend) Put(k string, v []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[k] = append([]byte(nil), v...)
	return nil
}

// Get returns a defensive copy of the encrypted value for key, or ErrNotFound if absent.
func (b *MemBackend) Get(k string) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.m[k]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

// Delete removes the entry for key from memory.
func (b *MemBackend) Delete(k string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, k)
	return nil
}

// List returns all keys matching the given prefix in lexicographical order.
func (b *MemBackend) List(prefix string) ([]string, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var keys []string
	for k := range b.m {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// ---- file backend (temporary / fallback) ----

// FileBackend stores encrypted entries as individual files inside a directory.
type FileBackend struct{ dir string }

// NewFileBackend creates a FileBackend rooted at dir with 0700 permissions.
func NewFileBackend(dir string) (*FileBackend, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &FileBackend{dir: dir}, nil
}

// path sanitizes key using filepath.Base (preventing path traversal) and returns its full path.
func (b *FileBackend) path(key string) string {
	return filepath.Join(b.dir, filepath.Base(key))
}

// Put writes value to a 0600 temporary (.tmp) file and atomically replaces the target via os.Rename.
func (b *FileBackend) Put(key string, value []byte) error {
	tmp := b.path(key) + ".tmp"
	if err := os.WriteFile(tmp, value, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.path(key)) // atomic replace
}

// Get reads the raw bytes for key from disk, returning ErrNotFound if the file does not exist.
func (b *FileBackend) Get(key string) ([]byte, error) {
	v, err := os.ReadFile(b.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return v, err
}

// Delete removes the file for key from disk, returning nil if it is already absent.
func (b *FileBackend) Delete(key string) error {
	err := os.Remove(b.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// List returns all non-temporary filenames matching prefix in sorted order.
func (b *FileBackend) List(prefix string) ([]string, error) {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) && !strings.HasSuffix(e.Name(), ".tmp") {
			keys = append(keys, e.Name())
		}
	}
	sort.Strings(keys)
	return keys, nil
}
