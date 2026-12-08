package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// ErrChainTampered is returned when audit log hash-chain verification detects tampering or missing entries.
var ErrChainTampered = errors.New("audit: chain tampered or broken")

// ErrNoAuditFile is returned when the target audit log file cannot be opened.
var ErrNoAuditFile = errors.New("audit: no audit file")

// VerifyChain reads an audit log file line by line and validates monotonic Index,
// PrevHash linkage, and SHA-256 entry hashes; returns ErrChainTampered on any discrepancy.
func VerifyChain(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return ErrNoAuditFile
	}
	defer file.Close()

	expectedPrevHash := GenesisHash
	var expectedIndex uint64 = 1

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if len(scanner.Bytes()) == 0 {
			continue
		}

		var entry AuditEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return fmt.Errorf("%w at index %d: invalid json: %v", ErrChainTampered, expectedIndex, err)
		}
		if entry.PrevHash != expectedPrevHash {
			return fmt.Errorf("%w at index %d: prev_hash mismatch", ErrChainTampered, expectedIndex)
		}
		if entry.Index != expectedIndex {
			return fmt.Errorf("%w at index %d: index mismatch (got %d)", ErrChainTampered, expectedIndex, entry.Index)
		}
		computed, err := entry.ComputeHash()
		if err != nil {
			return err
		}
		if computed != entry.Hash {
			return fmt.Errorf("%w at index %d: hash mismatch", ErrChainTampered, expectedIndex)
		}
		expectedPrevHash = entry.Hash
		expectedIndex++
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	return nil
}
