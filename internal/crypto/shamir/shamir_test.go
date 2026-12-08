package shamir

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func secret(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewShamirManagerValidation(t *testing.T) {
	cases := []struct{ parts, threshold int }{{1, 2}, {5, 1}, {3, 4}, {0, 0}}
	for _, c := range cases {
		if _, err := NewShamirManager(c.parts, c.threshold); err == nil {
			t.Errorf("parts=%d threshold=%d: expected error", c.parts, c.threshold)
		}
	}
	if _, err := NewShamirManager(5, 3); err != nil {
		t.Fatal(err)
	}
}

func TestAnyThresholdSubsetRecoversSecret(t *testing.T) {
	sm, _ := NewShamirManager(5, 3)
	sec := secret(t)
	shares, err := sm.Split(sec)
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 5 {
		t.Fatalf("want 5 shares, got %d", len(shares))
	}
	n := 0
	for i := 0; i < 5; i++ {
		for j := i + 1; j < 5; j++ {
			for k := j + 1; k < 5; k++ {
				got, err := sm.Combine([][]byte{shares[i], shares[j], shares[k]})
				if err != nil || !bytes.Equal(got, sec) {
					t.Fatalf("subset %d,%d,%d failed: %v", i, j, k, err)
				}
				n++
			}
		}
	}
	if n != 10 {
		t.Fatalf("expected 10 subsets, got %d", n)
	}
}

func TestFewerThanThresholdRejected(t *testing.T) {
	sm, _ := NewShamirManager(5, 3)
	shares, _ := sm.Split(secret(t))
	if _, err := sm.Combine(shares[:2]); err == nil {
		t.Fatal("2 shares must be rejected")
	}
}

func TestDuplicateShareRejected(t *testing.T) {
	sm, _ := NewShamirManager(5, 3)
	shares, _ := sm.Split(secret(t))
	if _, err := sm.Combine([][]byte{shares[0], shares[0], shares[1]}); err == nil {
		t.Fatal("duplicate share must be rejected")
	}
}

func TestCorruptedShareYieldsWrongSecret(t *testing.T) {
	sm, _ := NewShamirManager(5, 3)
	sec := secret(t)
	shares, _ := sm.Split(sec)
	bad := append([]byte(nil), shares[1]...)
	bad[0] ^= 0xff
	got, err := sm.Combine([][]byte{shares[0], bad, shares[2]})
	if err == nil && bytes.Equal(got, sec) {
		t.Fatal("corrupted share must not recover the secret")
	}
}

func TestShareSizeIsSecretPlusOne(t *testing.T) {
	sm, _ := NewShamirManager(5, 3)
	shares, _ := sm.Split(secret(t))
	for _, s := range shares {
		if len(s) != 33 {
			t.Fatalf("share len %d, want 33", len(s))
		}
	}
}
