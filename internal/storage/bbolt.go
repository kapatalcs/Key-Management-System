package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"time"

	"go.etcd.io/bbolt"
)

// DefaultBucketName is the default bbolt bucket name used for KMS storage.
const DefaultBucketName = "kms_vault"

// BoltBackend is an embedded, ACID-compliant key-value store backed by bbolt.
type BoltBackend struct {
	db         *bbolt.DB
	bucketName []byte
	filePath   string
}

// NewBoltBackend initializes the parent directory (0700), opens or creates the BoltDB file (0600),
// and ensures the target bucket exists. Defaults to DefaultBucketName when bucketName is empty.
func NewBoltBackend(path string, bucketName string) (*BoltBackend, error) {
	if bucketName == "" {
		bucketName = DefaultBucketName
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}

	db, err := bbolt.Open(path, 0o600, &bbolt.Options{
		Timeout: 1 * time.Second,
	})
	if err != nil {
		return nil, err
	}

	bName := []byte(bucketName)
	err = db.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bName)
		return err
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &BoltBackend{
		db:         db,
		bucketName: bName,
		filePath:   path,
	}, nil
}

// Put writes key and value inside a read-write bbolt transaction.
func (b *BoltBackend) Put(key string, value []byte) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(b.bucketName)
		if bucket == nil {
			return errors.New("storage: bucket not found")
		}
		return bucket.Put([]byte(key), value)
	})
}

// Get reads the value for key, returning ErrNotFound if absent.
// The returned byte slice is copied out of mmap memory before the transaction ends.
func (b *BoltBackend) Get(key string) ([]byte, error) {
	var result []byte
	err := b.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(b.bucketName)
		if bucket == nil {
			return ErrNotFound
		}
		v := bucket.Get([]byte(key))
		if v == nil {
			return ErrNotFound
		}
		result = append([]byte(nil), v...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Delete removes key from the bucket inside a read-write transaction.
func (b *BoltBackend) Delete(key string) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(b.bucketName)
		if bucket == nil {
			return nil
		}
		return bucket.Delete([]byte(key))
	})
}

// List returns all keys matching prefix using a B+Tree Cursor and Seek.
func (b *BoltBackend) List(prefix string) ([]string, error) {
	var keys []string
	prefixBytes := []byte(prefix)

	err := b.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(b.bucketName)
		if bucket == nil {
			return nil
		}
		c := bucket.Cursor()
		for k, _ := c.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, _ = c.Next() {
			keys = append(keys, string(k))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// Close closes the underlying BoltDB file.
func (b *BoltBackend) Close() error {
	return b.db.Close()
}

// FilePath returns the filesystem path of the BoltDB file.
func (b *BoltBackend) FilePath() string {
	return b.filePath
}

// BackupToFile writes an atomic hot backup (tx.WriteTo) of the live database
// to destPath with 0600 permissions without blocking concurrent reads.
func (b *BoltBackend) BackupToFile(destPath string) error {
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return b.db.View(func(tx *bbolt.Tx) error {
		_, err := tx.WriteTo(f)
		return err
	})
}

// RestoreBoltBackend copies a BoltDB backup file to targetPath (0600) and opens it as a BoltBackend.
func RestoreBoltBackend(backupPath string, targetPath string, bucketName string) (*BoltBackend, error) {
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return nil, err
	}

	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}

	if err := os.WriteFile(targetPath, data, 0o600); err != nil {
		return nil, err
	}

	return NewBoltBackend(targetPath, bucketName)
}
