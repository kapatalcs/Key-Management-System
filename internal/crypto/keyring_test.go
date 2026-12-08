package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestKeyringSealOpenRoundTrip(t *testing.T) {
	root, _ := GenerateKey()
	kr, _ := NewKeyring()
	blob, err := kr.Seal(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenKeyring(root, blob)
	if err != nil {
		t.Fatal(err)
	}
	v, k := kr.Active()
	gv, gk := got.Active()
	if v != gv || !bytes.Equal(k, gk) {
		t.Fatal("keyring mismatch after round trip")
	}
}

func TestOpenKeyringWrongRootKey(t *testing.T) {
	root, _ := GenerateKey()
	wrong, _ := GenerateKey()
	kr, _ := NewKeyring()
	blob, _ := kr.Seal(root)
	if _, err := OpenKeyring(wrong, blob); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("want ErrInvalidKeyring, got %v", err)
	}
}

func TestOpenKeyringCorruptedBlob(t *testing.T) {
	root, _ := GenerateKey()
	kr, _ := NewKeyring()
	blob, _ := kr.Seal(root)
	blob[len(blob)-1] ^= 0x01
	if _, err := OpenKeyring(root, blob); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("want ErrInvalidKeyring, got %v", err)
	}
}

func TestKeyringGetUnknownVersion(t *testing.T) {
	kr, _ := NewKeyring()
	if _, err := kr.Get(99); !errors.Is(err, ErrUnknownKeyVersion) {
		t.Fatalf("want ErrUnknownKeyVersion, got %v", err)
	}
}

func TestKeyringRotateKeepsOldVersions(t *testing.T) {
	kr, _ := NewKeyring()
	_, v1key := kr.Active()
	v, err := kr.Rotate()
	if err != nil || v != 2 {
		t.Fatalf("rotate: v=%d err=%v", v, err)
	}
	old, err := kr.Get(1)
	if err != nil || !bytes.Equal(old, v1key) {
		t.Fatal("v1 must stay readable after rotate")
	}
	if av, _ := kr.Active(); av != 2 {
		t.Fatal("active must be v2")
	}
}

func TestKeyringZero(t *testing.T) {
	kr, _ := NewKeyring()
	_, k := kr.Active()
	kr.Zero()
	if !bytes.Equal(k, make([]byte, KeySize)) {
		t.Fatal("key bytes not zeroed")
	}
	if len(kr.Keys) != 0 {
		t.Fatal("keys not removed")
	}
}

func TestEncryptAADBinding(t *testing.T) {
	key, _ := GenerateKey()
	blob, _ := Encrypt(key, []byte("secret"), []byte("a"))
	if _, err := Decrypt(key, blob, []byte("b")); !errors.Is(err, ErrDecrypt) {
		t.Fatal("different AAD must fail")
	}
	if pt, err := Decrypt(key, blob, []byte("a")); err != nil || string(pt) != "secret" {
		t.Fatal("round trip failed")
	}
}
