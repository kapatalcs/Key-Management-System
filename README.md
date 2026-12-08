# Enterprise Key & Secret Management System (KMS / PKI)

An enterprise-grade Key & Secret Management System built from scratch in **Go**, modeled after HashiCorp Vault's architecture. It implements **3-tier Envelope Encryption (KEK/DEK)**, **Shamir's Secret Sharing (SSS)**, a **Path-Bound AES-256-GCM Security Barrier**, an internal **X.509 PKI & ACME Certificate Automation Engine**, **HashiCorp Raft Multi-Node HA**, **PKCS#11 SoftHSM Abstraction**, OS-level **Memory Hardening**, and **TLS 1.3 mTLS**.

---

## Key Features

* **Layered Key Hierarchy & Envelope Encryption:**
  * `Root Key` -> Versioned `Keyring (KEK v1..vN)` -> Unique per-secret 256-bit `DEK` (OS CSPRNG).
  * **Online Key Rotation** and zero-plaintext **`RewrapSecret`** (`~2.5 µs/op`), migrating DEK envelopes to the active KEK without ever decrypting the underlying `Ciphertext`.
* **Seal / Unseal State Machine & Shamir's Secret Sharing ($k$-of-$n$):**
  * The `Root Key` is never stored on disk; it is split into 5 shares via Shamir's Secret Sharing ($\text{GF}(2^8)$ polynomial interpolation) and requires at least 3 shares (`3-of-5`) to `Unseal`.
  * While `Sealed`, all cryptographic, routing, and protected storage operations are rejected (`ErrSealed`).
* **Cryptographic Security Barrier & Embedded BoltDB:**
  * Persistent storage (`go.etcd.io/bbolt`) is treated as completely untrusted; every persisted value is encrypted via `AES-256-GCM` with path-bound `AAD` (`kms/barrier/<path>`) to prevent context/path swapping.
* **Pluggable Secret Engine Architecture:**
  * **KV Engine (`v1/kv/`):** Encrypted Key-Value secret storage (`read`, `write`, `delete`, `list`).
  * **PKI / CA Engine (`v1/pki/`):** 10-year self-signed ECDSA P-256 **Root CA**, 3-year **Intermediate CA** (`MaxPathLenZero: true`), and short-lived **Leaf X.509 Certificate** signing from verified CSRs.
  * **ACME-lite Engine (`v1/acme/`):** ECDSA account registration (`register`), domain ordering (`order`), `ecdsa.VerifyASN1` signature verification over `<challenge_token>:<domain>` (`verify`), and automated issuance (`finalize`).
* **Authentication, Path-Based RBAC & Replay Protection:**
  * 256-bit CSPRNG Opaque Tokens (`s.<hex>`) stored strictly as **SHA-256 hashes**, with TTL expiration and instant revocation.
  * Default-deny `PolicyEngine` supporting path wildcards (`v1/kv/dev/*`) and explicit `deny` overrides.
  * Unique per-request `Nonce` enforcement to block **Replay Attacks** (`ErrReplayDetected`).
* **Tamper-Evident Hash-Chain Audit Logging:**
  * Append-only JSONL audit log chaining every critical event via `SHA-256` (`PrevHash -> Hash`) with `fsync` durability and an independent `VerifyChain` verifier.
* **High Availability (Raft HA) & Disaster Recovery:**
  * Multi-node Active-Passive cluster powered by `github.com/hashicorp/raft` (`raft.FSM`, automatic leader election & standby failover) and atomic hot backups (`bbolt` `tx.WriteTo` via `BackupToFile` / `RestoreBoltBackend`).
* **HSM / PKCS#11 Abstraction & Memory Hardening:**
  * `CryptoProvider` interface decoupling key wrapping from raw byte keys, supporting both `SoftwareProvider` and PIN/slot-protected, non-extractable `SoftHSMProvider`.
  * Physical RAM pinning (`VirtualLock` / `mlock`) to prevent OS swap/pagefile leaks, dead-store-resistant zeroization (`SecureZero` via `clear` + `runtime.KeepAlive`), and real process memory dump (`.dmp` via `dbghelp.dll` `MiniDumpWriteDump`) forensic verification.
* **Mandatory TLS 1.3 mTLS Server, Go Client SDK & Prometheus Metrics:**
  * Mutual TLS (`tls.RequireAndVerifyClientCert`), Load Balancer `/health` (liveness) and `/ready` (readiness: `503` while sealed) endpoints, and RBAC-protected Prometheus `/metrics`.

---

## Package Structure

| Package Path | Description |
| :--- | :--- |
| `internal/crypto` | `AES-256-GCM` (`aead.go`), Versioned `Keyring` (`keyring.go`), `CryptoProvider` & `SoftHSMProvider` (`provider.go`), `VirtualLock` & `MiniDumpWriteDump` (`memguard.go`), Fuzz tests (`fuzz_test.go`). |
| `internal/crypto/shamir` | Shamir's Secret Sharing ($k$-of-$n$ Split & Combine) manager (`shamir.go`). |
| `internal/storage` | `Backend` interface (`backend.go`), `BoltBackend` & Hot Backup/Restore (`bbolt.go`), Path-bound `SecurityBarrier` (`barrier.go`), `hashicorp/raft` Multi-Node Cluster (`raft.go`). |
| `internal/engine` | `Engine` interface (`engine.go`), Longest-Prefix `Router` (`router.go`), `KVEngine` (`kv.go`), X.509 `PKIEngine` (`pki.go`), `ACMEEngine` (`acme.go`). |
| `internal/auth` | SHA-256 Opaque `TokenStore` (`token.go`) and Path-Wildcard RBAC `PolicyEngine` (`policy.go`). |
| `internal/audit` | SHA-256 Hash-Chain `AuditEvent` (`event.go`), Append-only `AuditLogger` (`logger.go`), and `VerifyChain` (`verify.go`). |
| `internal/core` | KMS State Machine (`Init`, `Unseal`, `Seal`, `HandleRequest`, `RotateKey`, `RewrapSecret`, Replay Guard, RBAC `Authorize`) (`kms.go`). |
| `internal/server` | TLS 1.3 mTLS HTTPS Server (`/v1/request`, `/health`, `/ready`, `/metrics`) (`server.go`) and Go mTLS Client SDK (`client.go`). |
| `main.go` | Interactive KMS Administration CLI. |

---

## Deployment & Usage Guide

### 1. Prerequisites
* **Go:** `1.24+` (tested with `go 1.27`)
* **OS:** Windows (uses `VirtualLock` and `dbghelp.dll` for OS-level memory hardening and dump tests)

### 2. Running Tests, Fuzzing & Benchmarks

```powershell
# 1. Run all unit & integration tests (Raft failover, mTLS, PKI, ACME, memory dump)
go test -v ./...

# 2. Run static analysis
go vet ./...

# 3. Run cryptographic fuzzing tests
go test -fuzz=FuzzDecryptArbitraryBlob -fuzztime=3s ./internal/crypto
go test -fuzz=FuzzOpenKeyringArbitraryBlob -fuzztime=3s ./internal/crypto

# 4. Run performance benchmarks
go test -bench=Benchmark -benchmem ./internal/core
```

### 3. Interactive CLI (`main.go`)

```powershell
go run main.go
```
1. Select **`1. Initialize`** to initialize the KMS; save the 5 generated hex Shamir shares (`Share 1..5`).
2. Select **`2. Unseal`** and enter any 3 of the 5 shares. The KMS transitions to `Unsealed` and issues an initial `Root Token`.
3. Use **`5. KV Put Secret`** and **`6. KV Get Secret`** to manage encrypted secrets.
4. Select **`12. Rotate Key (KEK)`** to perform online key rotation (`v1 -> v2`).
5. Select **`11. Verify Audit Chain`** to verify the cryptographic integrity of `./kms-data/audit.log`.

### 4. Multi-Node Raft Cluster & mTLS API Usage

```go
// 3-Node TCP Raft Cluster Setup:
node1, _ := storage.NewTCPRaftNode("node-1", "10.0.0.1:8200", bolt1)
node1.Bootstrap(map[string]string{
    "node-1": "10.0.0.1:8200",
    "node-2": "10.0.0.2:8200",
    "node-3": "10.0.0.3:8200",
})

// mTLS HTTPS Server & Go Client:
srv := server.NewServer(kmsInstance)
tlsCfg := server.NewServerTLSConfig(serverCert, clientCAPool)
```

---

## Technical Documentation

* **[STRIDE Threat Model, Trust Boundaries & Incident Response](docs/THREAT_MODEL_AND_ARCHITECTURE.md)**
* **[Audit Event JSON Schema & Benchmark Performance Report](docs/AUDIT_SCHEMA_AND_BENCHMARK.md)**
