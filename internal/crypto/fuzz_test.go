package crypto

import (
	"bytes"
	"testing"
)

func FuzzDecryptArbitraryBlob(f *testing.F) {
	f.Add([]byte{}, []byte{})
	f.Add([]byte("short"), []byte("aad"))
	f.Add(bytes.Repeat([]byte{0x42}, 64), []byte("kms/kv/test"))
	key := bytes.Repeat([]byte{0x11}, KeySize)
	f.Fuzz(func(t *testing.T, blob, aad []byte) {
		_, _ = Decrypt(key, blob, aad)
		ct, err := Encrypt(key, blob, aad)
		if err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		pt, err := Decrypt(key, ct, aad)
		if err != nil {
			t.Fatalf("Decrypt failed: %v", err)
		}
		if !bytes.Equal(pt, blob) {
			t.Fatal("fuzz round-trip plaintext mismatch")
		}
	})
}
func FuzzOpenKeyringArbitraryBlob(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("{invalid-json"))
	f.Add(bytes.Repeat([]byte{0xFF}, 128))
	rootKey := bytes.Repeat([]byte{0x22}, KeySize)
	f.Fuzz(func(t *testing.T, randomBlob []byte) {
		_, _ = OpenKeyring(rootKey, randomBlob)
	})
}
