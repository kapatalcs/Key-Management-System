package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestSoftwareProviderKeyringRoundTrip(t *testing.T) {
	sp := NewSoftwareProvider()
	rawKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.ImportKey("root-v1", rawKey); err != nil {
		t.Fatal(err)
	}

	kr, err := NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := kr.SealWithProvider(sp, "root-v1")
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenKeyringWithProvider(sp, "root-v1", blob)
	if err != nil {
		t.Fatal(err)
	}
	_, k1 := kr.Active()
	_, k2 := opened.Active()
	if !bytes.Equal(k1, k2) {
		t.Fatal("opened keyring active KEK mismatch")
	}
	_ = sp.Close()
	if _, err := sp.WrapKey("root-v1", []byte("test"), nil); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound after Close, got: %v", err)
	}
}

func TestSoftHSMProviderPKCS11Lifecycle(t *testing.T) {

	hsm := NewSoftHSMProvider(0, "123456")

	if err := hsm.GenerateKey("hsm-root"); !errors.Is(err, ErrHSMNotLoggedIn) {
		t.Fatalf("expected ErrHSMNotLoggedIn before Login, got: %v", err)
	}
	if err := hsm.Login("123"); !errors.Is(err, ErrHSMInvalidPIN) {
		t.Fatalf("expected ErrHSMInvalidPIN for wrong PIN, got: %v", err)
	}

	if err := hsm.Login("123456"); err != nil {
		t.Fatal(err)
	}
	if err := hsm.GenerateKey("hsm-root"); err != nil {
		t.Fatal(err)
	}
	// 4. Seal & Open Keyring via HSM
	kr, err := NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := kr.SealWithProvider(hsm, "hsm-root")
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenKeyringWithProvider(hsm, "hsm-root", blob)
	if err != nil {
		t.Fatal(err)
	}
	_, k1 := kr.Active()
	_, k2 := opened.Active()
	if !bytes.Equal(k1, k2) {
		t.Fatal("keyring opened with HSM did not match")
	}
	if err := hsm.Logout(); err != nil {
		t.Fatal(err)
	}
	if _, err := hsm.UnwrapKey("hsm-root", blob, keyringAAD); !errors.Is(err, ErrHSMNotLoggedIn) {
		t.Fatalf("expected ErrHSMNotLoggedIn after Logout, got: %v", err)
	}

}
