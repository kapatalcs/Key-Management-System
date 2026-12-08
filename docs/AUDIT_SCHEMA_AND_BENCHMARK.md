# Audit Event JSON Schema & Benchmark Performance Report

This document specifies the formal JSON Schema for **Tamper-Evident Audit Logs** and reports real hardware **Benchmark & Fuzzing** results for the KMS cryptographic core.

---

## 1. Audit Event JSON Schema Specification

Every security-critical event (`unseal`, `seal`, `auth`, `request`, `key_rotate`, `replay`) is persisted to `audit.log` in **JSON Lines (`.jsonl`)** format as an append-only, cryptographically linked **SHA-256 Hash-Chain**.

### Zero-Secret Leak Policy
* **No Plaintext Secrets:** Request payload values (`Data`) and private keys are never logged.
* **No Raw Tokens:** Raw client tokens (`s.<hex>`) are never logged; only their **SHA-256 hex digest (`actor_token_hash`)** is recorded.

### JSON Schema (Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KMSAuditEntry",
  "description": "Tamper-evident hash-chained KMS audit log entry",
  "type": "object",
  "required": [
    "index",
    "prev_hash",
    "event",
    "hash"
  ],
  "properties": {
    "index": {
      "type": "integer",
      "minimum": 1,
      "description": "Monotonically increasing sequence number starting at 1."
    },
    "prev_hash": {
      "type": "string",
      "pattern": "^[a-f0-9]{64}$",
      "description": "SHA-256 hex digest of the preceding entry (64 zeroes / GenesisHash for Index 1)."
    },
    "event": {
      "type": "object",
      "required": ["timestamp", "type", "allowed"],
      "properties": {
        "timestamp": {
          "type": "string",
          "format": "date-time",
          "description": "RFC3339Nano UTC timestamp."
        },
        "type": {
          "type": "string",
          "enum": ["unseal", "seal", "auth", "request", "key_rotate", "replay"],
          "description": "Audit event category."
        },
        "actor_token_hash": {
          "type": "string",
          "pattern": "^[a-f0-9]{64}$",
          "description": "SHA-256 hex digest of the actor's client token (raw token is never stored)."
        },
        "path": {
          "type": "string",
          "description": "Target KMS path (e.g., v1/kv/prod, v1/pki/sign)."
        },
        "operation": {
          "type": "string",
          "enum": ["read", "write", "delete", "list"],
          "description": "Engine operation requested."
        },
        "allowed": {
          "type": "boolean",
          "description": "Whether the operation was authorized and permitted."
        },
        "error": {
          "type": "string",
          "description": "Error reason when denied or failed."
        }
      },
      "additionalProperties": false
    },
    "hash": {
      "type": "string",
      "pattern": "^[a-f0-9]{64}$",
      "description": "SHA-256 integrity digest computed over index, prev_hash, and serialized event JSON."
    }
  },
  "additionalProperties": false
}
```

### Example Log Entries (`audit.log`)
```json
{"index":1,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","event":{"timestamp":"2026-11-20T17:40:00.120451Z","type":"unseal","allowed":true},"hash":"8f9d2a7e4b1c3e5f0a9d8c7b6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f"}
{"index":2,"prev_hash":"8f9d2a7e4b1c3e5f0a9d8c7b6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f","event":{"timestamp":"2026-11-20T17:40:01.442910Z","type":"request","actor_token_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","path":"v1/kv/prod","operation":"write","allowed":true},"hash":"3c7a1f9e8b2d4c6a0f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6e5f4a3b2"}
```

### Chain Verification Formula (`internal/audit/verify.go`)
For every line $i \ge 1$, `VerifyChain(path)` enforces three invariants:
1. $\text{Index}_i == i$ (detects deleted or reordered entries)
2. $\text{PrevHash}_i == \text{Hash}_{i-1}$ (where $\text{Hash}_0 = \text{GenesisHash} = 0^{64}$)
3. $\text{Hash}_i == \text{SHA256}(\text{Index}_i \text{ ":" } \text{PrevHash}_i \text{ ":" } \text{JSON}(\text{Event}_i))$

---

## 2. Benchmark & Performance Report

### Test Environment
* **CPU:** `AMD Ryzen 5 7640HS w/ Radeon 760M Graphics` (12 Logical Cores)
* **OS / Arch:** `Windows / amd64`
* **Command:** `go test -bench=Benchmark -benchmem ./internal/core`

### Cryptographic Operation Results

| Benchmark | Iterations | Latency | Throughput | Memory (`B/op`) | Allocations (`allocs/op`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`BenchmarkEncryptDecryptSecret-12`**<br>*(Full Envelope Encrypt + Decrypt)* | `562,270` | **`3,295 ns/op`** (~3.30 µs) | **~303,490 ops/sec** | `5,472 B/op` | `18 allocs/op` |
| **`BenchmarkRewrapSecret-12`**<br>*(Zero-Plaintext Key Rotation Rewrap)* | `1,000,000` | **`2,519 ns/op`** (~2.52 µs) | **~396,980 ops/sec** | `2,768 B/op` | `10 allocs/op` |

### Engineering Analysis
1. **Envelope Encryption (`Rewrap`) Efficiency:**
   * A full `EncryptSecret` + `DecryptSecret` round-trip encrypts and decrypts both the secret payload (`Ciphertext`) and its 32-byte `DEK` (`3,295 ns/op`, `5,472 B/op`).
   * Following a key rotation (`RotateKey`), `RewrapSecret` migrates records **without decrypting the payload `Ciphertext`**, unwrapping only the 32-byte `DEK` with the historical KEK and re-wrapping it under the active KEK.
   * Consequently, `RewrapSecret` achieves **23.5% lower latency (`2,519 ns/op`)** and **49.4% lower memory allocation (`2,768 B/op`)** than full re-encryption.

---

## 3. Fuzzing (Negative Security) Report

* **Commands:**
  * `go test -fuzz=FuzzDecryptArbitraryBlob -fuzztime=2s ./internal/crypto`
  * `go test -fuzz=FuzzOpenKeyringArbitraryBlob -fuzztime=2s ./internal/crypto`

| Fuzz Target | Workers | Total Executions | Rate | Result |
| :--- | :---: | :---: | :---: | :---: |
| **`FuzzDecryptArbitraryBlob`** | 12 | `353,374` | `167,915 execs/sec` | **0 Panics (`PASS`)** |
| **`FuzzOpenKeyringArbitraryBlob`** | 12 | `358,769` | `171,025 execs/sec` | **0 Panics (`PASS`)** |
