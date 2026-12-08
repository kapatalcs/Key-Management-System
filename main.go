package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"kms/internal/audit"
	"kms/internal/core"
	"kms/internal/crypto"
	"kms/internal/crypto/shamir"
	"kms/internal/engine"
	"kms/internal/storage"
)

// Default Shamir share count and local file paths for the KMS CLI.
const (
	totalShares = 5
	dataPath    = "./kms-data/kms.db"
	auditPath   = "./kms-data/audit.log"
)

// main initializes the BoltDB backend, 3-of-5 Shamir manager, and hash-chain
// AuditLogger, then launches the interactive KMS CLI.
func main() {
	backend, err := storage.NewBoltBackend(dataPath, "kms_vault")
	if err != nil {
		fatal(err)
	}
	defer backend.Close()
	sm, err := shamir.NewShamirManager(totalShares, 3)
	if err != nil {
		fatal(err)
	}
	auditLogger, err := audit.NewFileLogger(auditPath)
	if err != nil {
		fatal(err)
	}
	defer auditLogger.Close()

	kms := core.New(backend, sm)
	kms.SetAuditLogger(auditLogger)
	kms.SetRequireNonce(true)

	fmt.Println("Initial state:", kms.State())
	menu(kms, sm.Threshold)
}

// menu runs the interactive CLI loop for managing the KMS state machine,
// KV engine, key rotation, tokens, and audit chain verification.
func menu(kms *core.KMS, threshold int) {
	var activeToken string
	for {
		fmt.Println("\n=== KMS ===")
		if activeToken != "" {
			fmt.Printf("Active Token: %s\n", activeToken)
		} else {
			fmt.Println("Active Token: (none)")
		}
		fmt.Println("1. Initialize")
		fmt.Println("2. Unseal")
		fmt.Println("3. Show State")
		fmt.Println("4. Seal")
		fmt.Println("5. KV Put Secret")
		fmt.Println("6. KV Get Secret")
		fmt.Println("7. KV Delete Secret")
		fmt.Println("8. KV List Secrets")
		fmt.Println("9. Create Token")
		fmt.Println("10. Set Active Token")
		fmt.Println("11. Verify Audit Chain")
		fmt.Println("12. Rotate Key (KEK)")
		fmt.Println("0. Exit")
		fmt.Print("Select operation: ")
		var choice int
		fmt.Scanln(&choice)
		switch choice {
		case 1:
			doInit(kms, threshold)
		case 2:
			tok := doUnseal(kms, threshold)
			if tok != "" {
				activeToken = tok
			}
		case 3:
			fmt.Println("Current state:", kms.State())
		case 4:
			kms.Seal()
			activeToken = ""
			fmt.Println("KMS sealed. Active token cleared.")
		case 5:
			doKVPut(kms, activeToken)
		case 6:
			doKVGet(kms, activeToken)
		case 7:
			doKVDelete(kms, activeToken)
		case 8:
			doKVList(kms, activeToken)
		case 9:
			tok := doCreateToken(kms)
			if tok != "" {
				fmt.Print("Use this token as active token? (y/n): ")
				var ans string
				fmt.Scanln(&ans)
				if strings.ToLower(strings.TrimSpace(ans)) == "y" {
					activeToken = tok
					fmt.Println("Active token updated.")
				}
			}
		case 10:
			fmt.Print("Enter token: ")
			var tok string
			fmt.Scanln(&tok)
			activeToken = strings.TrimSpace(tok)
			fmt.Println("Active token updated.")
		case 11:
			if err := audit.VerifyChain(auditPath); err != nil {
				fmt.Println("AUDIT CHAIN TAMPERED / INVALID:", err)
			} else {
				fmt.Println("Audit chain verified OK! All entries are intact.")
			}
		case 12:
			newVer, err := kms.RotateKey()
			if err != nil {
				fmt.Println("Key rotation failed:", err)
			} else {
				fmt.Printf("Key rotated successfully! New active KEK version: v%d\n", newVer)
			}
		case 0:
			fmt.Println("Exiting...")
			return
		default:
			fmt.Println("Invalid operation.")
		}
	}
}

// doInit triggers initial KMS setup and prints the generated Shamir shares in hex format.
func doInit(kms *core.KMS, threshold int) {
	shares, err := kms.Init()
	if err != nil {
		fmt.Println("Init failed:", err)
		return
	}
	fmt.Println("\n=== KMS INIT ===")
	fmt.Printf("Generated %d shares, threshold %d.\n\n", len(shares), threshold)
	for i, s := range shares {
		fmt.Printf("Share %d: %s\n", i+1, hex.EncodeToString(s))
	}
	fmt.Println("\nSave these shares securely. They are shown only once.")
}

// doUnseal collects threshold Shamir shares from the operator to transition the KMS
// to the Unsealed state and issues a 24-hour initial Root Token.
func doUnseal(kms *core.KMS, threshold int) string {
	fmt.Printf("\n=== KMS UNSEAL (%d shares) ===\n", threshold)
	shares := make([][]byte, threshold)
	for i := range shares {
		fmt.Printf("Enter share %d: ", i+1)
		var in string
		fmt.Scanln(&in)
		s, err := hex.DecodeString(in)
		if err != nil {
			fmt.Println("Invalid share:", err)
			return ""
		}
		shares[i] = s
	}
	if err := kms.Unseal(shares); err != nil {
		fmt.Println("Unseal failed:", err)
		return ""
	}
	fmt.Println("KMS successfully unsealed.")

	rootToken, _, err := kms.CreateToken([]string{"root"}, 24*time.Hour)
	if err != nil {
		fmt.Println("Warning: Failed to create root token:", err)
		return ""
	}
	fmt.Println("Initial Root Token generated:", rootToken)
	return rootToken
}

// doCreateToken issues a new cryptographic Opaque Token with the specified
// RBAC policies and TTL.
func doCreateToken(kms *core.KMS) string {
	if kms.State() != core.Unsealed {
		fmt.Println("Error: KMS must be unsealed to create a token.")
		return ""
	}
	fmt.Print("Enter policy names (comma-separated, e.g. root or dev): ")
	var pInput string
	fmt.Scanln(&pInput)
	var policies []string
	for _, p := range strings.Split(pInput, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			policies = append(policies, p)
		}
	}
	if len(policies) == 0 {
		fmt.Println("Error: At least one policy is required.")
		return ""
	}

	fmt.Print("Enter TTL in hours (e.g. 1 or 24): ")
	var hours int
	fmt.Scanln(&hours)
	if hours <= 0 {
		hours = 1
	}

	token, _, err := kms.CreateToken(policies, time.Duration(hours)*time.Hour)
	if err != nil {
		fmt.Println("Create token failed:", err)
		return ""
	}
	fmt.Printf("Token successfully created!\nToken: %s\nPolicies: %v\nTTL: %dh\n", token, policies, hours)
	return token
}

// fatal prints a critical startup error to stderr and exits the process.
func fatal(err error) {
	fmt.Fprintln(os.Stderr, "fatal:", err)
	os.Exit(1)
}

// doKVPut sends an encrypted write (OpWrite) request to the KV engine with
// a unique replay-protection Nonce and the active session token.
func doKVPut(kms *core.KMS, token string) {
	fmt.Print("Enter secret path (e.g. myapp or v1/kv/myapp): ")
	var path string
	fmt.Scanln(&path)

	if !strings.HasPrefix(path, "v1/kv/") {
		path = "v1/kv/" + strings.TrimPrefix(path, "/")
	}

	fmt.Print("Enter key (e.g. password): ")
	var key string
	fmt.Scanln(&key)

	fmt.Print("Enter value: ")
	var val string
	fmt.Scanln(&val)

	data := map[string]any{key: val}

	req := &engine.Request{
		Nonce:     generateNonce(),
		Token:     token,
		Operation: engine.OpWrite,
		Path:      path,
		Data:      data,
	}
	resp, err := kms.HandleRequest(req)
	if err != nil {
		fmt.Println("Put failed:", err)
		return
	}
	fmt.Println("Secret successfully written! Status:", resp.Data["status"])
}

// doKVGet sends a read (OpRead) request to the KV engine with
// a unique replay-protection Nonce and the active session token.
func doKVGet(kms *core.KMS, token string) {
	fmt.Print("Enter secret path (e.g. myapp or v1/kv/myapp): ")
	var path string
	fmt.Scanln(&path)

	if !strings.HasPrefix(path, "v1/kv/") {
		path = "v1/kv/" + strings.TrimPrefix(path, "/")
	}

	req := &engine.Request{
		Nonce:     generateNonce(),
		Token:     token,
		Operation: engine.OpRead,
		Path:      path,
	}
	resp, err := kms.HandleRequest(req)
	if err != nil {
		fmt.Println("Get failed:", err)
		return
	}
	fmt.Println("Secret successfully read! Secret:", resp.Data)
}

// doKVList sends a list (OpList) request to the KV engine with
// a unique replay-protection Nonce and the active session token.
func doKVList(kms *core.KMS, token string) {
	fmt.Print("Enter secret path (e.g. myapp or v1/kv/myapp): ")
	var path string
	fmt.Scanln(&path)

	if !strings.HasPrefix(path, "v1/kv/") {
		path = "v1/kv/" + strings.TrimPrefix(path, "/")
	}

	req := &engine.Request{
		Nonce:     generateNonce(),
		Token:     token,
		Operation: engine.OpList,
		Path:      path,
	}
	resp, err := kms.HandleRequest(req)
	if err != nil {
		fmt.Println("List failed:", err)
		return
	}
	fmt.Println("Secret successfully listed! Keys:", resp.Data["keys"])
}

// doKVDelete sends a delete (OpDelete) request to the KV engine with
// a unique replay-protection Nonce and the active session token.
func doKVDelete(kms *core.KMS, token string) {
	fmt.Print("Enter secret path (e.g. myapp or v1/kv/myapp): ")
	var path string
	fmt.Scanln(&path)

	if !strings.HasPrefix(path, "v1/kv/") {
		path = "v1/kv/" + strings.TrimPrefix(path, "/")
	}

	req := &engine.Request{
		Nonce:     generateNonce(),
		Token:     token,
		Operation: engine.OpDelete,
		Path:      path,
	}
	resp, err := kms.HandleRequest(req)
	if err != nil {
		fmt.Println("Delete failed:", err)
		return
	}
	fmt.Println("Secret successfully deleted! Status:", resp.Data["status"])
}

// generateNonce generates a CSPRNG-backed 16-byte (32 hex chars) unique request ID
// to defend against replay attacks.
func generateNonce() string {
	b, err := crypto.GenerateKey()
	if err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:16])
}
