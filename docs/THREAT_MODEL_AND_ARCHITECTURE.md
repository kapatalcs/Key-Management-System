# Threat Model (STRIDE), Trust Boundaries & Incident Response

This document defines the **Trust Boundaries**, **STRIDE Threat Model**, and **Incident Response Standard Operating Procedures (SOP)** for the Enterprise KMS & PKI system.

---

## 1. Architecture & Trust Boundaries

The system isolates data flowing from untrusted networks to persistent disk storage across **4 distinct Trust Boundaries**:

```mermaid
flowchart TD
    subgraph Untrusted_Network ["Untrusted Network"]
        Client["Client / Microservice\n(server.Client)"]
        Prometheus["Prometheus Scraper"]
    end

    subgraph TB1 ["Trust Boundary 1: TLS 1.3 & mTLS Perimeter (internal/server)"]
        HTTPS["HTTPS / mTLS Server\n(tls.RequireAndVerifyClientCert)"]
        Endpoints["/v1/request | /health | /ready | /metrics"]
    end

    subgraph TB2 ["Trust Boundary 2: Auth, RBAC & Replay Guard (internal/core & internal/auth)"]
        ReplayGuard["Replay Guard\n(Unique Nonce Check)"]
        TokenStore["TokenStore\n(SHA-256 Opaque Token Validation & TTL)"]
        PolicyEngine["PolicyEngine\n(Default-Deny Path Wildcard RBAC)"]
    end

    subgraph TB3 ["Trust Boundary 3: Cryptographic Execution & Engines (internal/engine)"]
        Router["Longest-Prefix Router"]
        KV["KV Engine\n(v1/kv/)"]
        PKI["PKI Engine\n(v1/pki/ - Root & Intermediate CA)"]
        ACME["ACME Engine\n(v1/acme/ - ECDSA Challenge)"]
        Barrier["SecurityBarrier\n(AES-256-GCM + Path-Bound AAD)"]
    end

    subgraph TB4 ["Trust Boundary 4: Root of Trust & Locked Memory (internal/crypto)"]
        Keyring["Versioned Keyring (KEK v1..vN)\n(VirtualLock / mlock + SecureZero)"]
        Shamir["Shamir's Secret Sharing (3-of-5)"]
        HSM["CryptoProvider / SoftHSM (PKCS#11)"]
    end

    subgraph Untrusted_Storage ["Untrusted Storage & Replication (internal/storage)"]
        Raft["HashiCorp Raft Consensus\n(Leader / Standby Replication)"]
        BoltDB["BoltDB (bbolt) File\n(Ciphertext Only)"]
        AuditLog["Tamper-Evident Audit Log\n(SHA-256 Hash-Chain JSONL)"]
    end

    Client -->|"mTLS + Nonce + Token"| HTTPS
    Prometheus -->|"mTLS + X-KMS-Token"| HTTPS
    HTTPS --> Endpoints
    Endpoints --> ReplayGuard
    ReplayGuard --> TokenStore
    TokenStore --> PolicyEngine
    PolicyEngine --> Router
    Router --> KV & PKI & ACME
    KV & PKI & ACME --> Barrier
    Barrier <-->|"Wrap / Unwrap"| Keyring
    Shamir & HSM -->|"Unseal / SealWithProvider"| Keyring
    Barrier -->|"Ciphertext Only"| Raft
    Raft --> BoltDB
    ReplayGuard & TokenStore & PolicyEngine & Router -->|"Zero-Secret Event"| AuditLog
```

### Trust Boundary Summary
1. **Boundary 1 — Network & mTLS Perimeter (`internal/server`):** Enforces minimum **TLS 1.3** and `tls.RequireAndVerifyClientCert`. Connections without a valid X.509 client certificate are rejected during the TLS handshake before reaching HTTP handlers. Request bodies are capped at **1 MB** (`http.MaxBytesReader`) to prevent OOM DoS.
2. **Boundary 2 — Auth, RBAC & Replay Guard (`internal/core`, `internal/auth`):**
   * Unique per-request `Nonce` enforcement rejects replayed packets (`ErrReplayDetected`).
   * Opaque tokens are stored strictly as **SHA-256 hashes** (`auth/tokens/<hash>`).
   * `PolicyEngine` enforces a **Default-Deny** model where explicit `deny` rules always override `allow`.
3. **Boundary 3 — Cryptographic Storage Barrier (`internal/storage/barrier.go`):**
   * The underlying `BoltBackend` and `RaftBackend` are treated as **untrusted**.
   * Every entry persisted to disk or replicated via Raft is encrypted using `AES-256-GCM` with path-bound `AAD` (`"kms/barrier/" + path`).
4. **Boundary 4 — Root of Trust & Locked Physical Memory (`internal/crypto`):**
   * While `Unsealed`, the `rootKey` and all loaded `Keyring` KEKs are pinned in physical RAM via `VirtualLock` (`mlock`) to prevent OS swap/pagefile leakage.
   * On `Seal()` or `UnlockMemory()`, key buffers are zeroed via `SecureZero` (`clear` + `runtime.KeepAlive`) to prevent compiler dead-store elimination.

---

## 2. STRIDE Threat Model & Mitigations

| STRIDE Category | Threat Scenario | Implemented Mitigation | Module / Code |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** | An attacker impersonates an authorized microservice or ACME client. | • Mandatory **TLS 1.3 mTLS** client certificate verification.<br>• 256-bit CSPRNG Opaque Tokens (`s.<hex>`) verified via SHA-256 hash.<br>• **ECDSA P-256** challenge-response signature verification (`<challenge_token>:<domain>`). | `internal/server/server.go`<br>`internal/auth/token.go`<br>`internal/engine/acme.go` |
| **T — Tampering** | An attacker modifies `kms.db` bytes on disk or swaps ciphertext between paths. | • **AES-256-GCM** authenticated encryption (any 1-bit flip yields `ErrCorruptEntry`).<br>• **Path-Bound AAD (`kms/barrier/<path>`)** and **Version-Bound AAD (`kms/dek` + `version`)** prevent context/version swapping. | `internal/storage/barrier.go`<br>`internal/crypto/aead.go`<br>`internal/core/kms.go` |
| **R — Repudiation** | A privileged actor denies accessing a secret or deletes lines from `audit.log`. | • Append-only **Tamper-Evident SHA-256 Hash-Chain Audit Log** with `fsync`.<br>• Independent `audit.VerifyChain()` detects deleted or modified entries. | `internal/audit/event.go`<br>`internal/audit/logger.go`<br>`internal/audit/verify.go` |
| **I — Information Disclosure** | Secrets or keys leak via audit logs, error messages, swap files, or RAM dumps. | • Audit logs never record plaintext secrets or raw tokens (`ActorTokenHash` only).<br>• Generic `ErrDecrypt` and `ErrInvalidShares` prevent error oracles; `ConstantTimeCompare` protects HSM PINs.<br>• `VirtualLock` (`mlock`), `SecureZero`, and `PKCS#11 SoftHSM` non-extractable keys. | `internal/crypto/memguard.go`<br>`internal/crypto/provider.go`<br>`internal/core/kms.go` |
| **D — Denial of Service** | Malformed payloads panic the server, huge payloads exhaust RAM, or the leader crashes. | • **712,000+ fuzzing executions** (`FuzzDecrypt`, `FuzzOpenKeyring`) with 0 panics, `nil` guards, and 1 MB HTTP body limit.<br>• 3-node **HashiCorp Raft** cluster provides automatic leader failover. | `internal/crypto/fuzz_test.go`<br>`internal/server/server.go`<br>`internal/storage/raft.go` |
| **E — Elevation of Privilege** | A restricted token reads `/metrics` or `v1/kv/prod`, or a leaf cert signs sub-CAs. | • Default-Deny RBAC with `CapDeny` precedence (enforced on `/metrics` via `sys/metrics`).<br>• Intermediate CA sets `MaxPathLenZero: true`; leaf certs enforce `IsCA: false` and cannot exceed CA validity.<br>• Duplicate Shamir share `Unseal` bypass protection. | `internal/auth/policy.go`<br>`internal/engine/pki.go`<br>`internal/core/kms.go` |

---

## 3. Incident Response Procedures (Key & Token Compromise)

### Scenario A: Client Token Compromise
1. **Revoke:** Immediately revoke the exposed token via `TokenStore.RevokeToken()` (`Revoked = true`).
2. **Forensics:** Run `audit.VerifyChain("./kms-data/audit.log")` to verify log integrity, then filter all accessed `path` records matching the token's `actor_token_hash`.
3. **Rotate Downstream Secrets:** Rotate credentials stored at the affected `v1/kv/*` paths in target applications.

### Scenario B: KEK Aging or Suspected Key Compromise
1. **Emergency Seal:** If an active breach is suspected, call `kms.Seal()` to immediately wipe all KEKs and `rootKey` from physical RAM (`UnlockMemory` / `Zero`). The `/ready` endpoint automatically returns `503 Service Unavailable`.
2. **Online Key Rotation:** Once secured and unsealed, invoke `kms.RotateKey()` to generate a new active KEK version (`vN+1`) and persist the sealed keyring.
3. **Zero-Plaintext Rewrap:** Re-wrap existing encrypted records via `kms.RewrapSecret()` to migrate DEK envelopes to `vN+1` without decrypting payload ciphertexts.

### Scenario C: Total Data Center Loss (Disaster Recovery)
1. Transfer the latest atomic hot backup (`backup.db`) produced by `BoltBackend.BackupToFile()` to a clean host.
2. Restore the database using `storage.RestoreBoltBackend(backupPath, targetPath, "kms_vault")`.
3. Provide at least 3 of the 5 Shamir shares (`3-of-5`) to `kms.Unseal(shares)` to resume operations with zero data loss.
