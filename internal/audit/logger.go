package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// AuditLogger appends security events to disk as a SHA-256 hash-chained JSONL file.
type AuditLogger struct {
	mu           sync.Mutex
	file         *os.File
	lastHash     string
	currentIndex uint64
}

// NewFileLogger opens or creates the append-only audit log file (0600) and recovers
// the last committed Index and Hash to resume the chain seamlessly across restarts.
func NewFileLogger(path string) (*AuditLogger, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}

	lastHash := GenesisHash
	var currentIndex uint64 = 0

	var lastLine string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if line := scanner.Text(); line != "" {
			lastLine = line
		}
	}
	if err := scanner.Err(); err != nil {
		file.Close()
		return nil, err
	}

	if lastLine != "" {
		var lastEntry AuditEntry
		if err := json.Unmarshal([]byte(lastLine), &lastEntry); err != nil {
			file.Close()
			return nil, err
		}
		lastHash = lastEntry.Hash
		currentIndex = lastEntry.Index
	}

	return &AuditLogger{
		file:         file,
		lastHash:     lastHash,
		currentIndex: currentIndex,
	}, nil
}

// Log chains an AuditEvent onto the previous hash, appends it as JSONL,
// and flushes immediately to disk via fsync (file.Sync).
func (l *AuditLogger) Log(event AuditEvent) (*AuditEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	entry := &AuditEntry{
		Index:    l.currentIndex + 1,
		PrevHash: l.lastHash,
		Event:    event,
	}

	hash, err := entry.ComputeHash()
	if err != nil {
		return nil, err
	}
	entry.Hash = hash

	data, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')

	if _, err := l.file.Write(data); err != nil {
		return nil, err
	}

	if err := l.file.Sync(); err != nil {
		return nil, err
	}

	l.lastHash = hash
	l.currentIndex = entry.Index

	return entry, nil
}

// Close flushes and closes the underlying audit log file.
func (l *AuditLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}
