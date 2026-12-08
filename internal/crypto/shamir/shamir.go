package shamir

import (
	"fmt"

	vaultshamir "github.com/hashicorp/vault/shamir"
)

// ShamirManager holds the total share count (Parts) and quorum (Threshold)
// parameters for Shamir's Secret Sharing.
type ShamirManager struct {
	Parts     int
	Threshold int
}

// NewShamirManager validates share parameters and constructs a new ShamirManager.
func NewShamirManager(parts, threshold int) (*ShamirManager, error) {
	if parts < 2 {
		return nil, fmt.Errorf("parts must be at least 2")
	}

	if threshold < 2 {
		return nil, fmt.Errorf("threshold must be at least 2")
	}

	if threshold > parts {
		return nil, fmt.Errorf("threshold cannot be greater than parts")
	}

	return &ShamirManager{
		Parts:     parts,
		Threshold: threshold,
	}, nil
}

// Split divides secret into Parts shares using Shamir's Secret Sharing;
// at least Threshold shares are required to reconstruct it.
func (s *ShamirManager) Split(secret []byte) ([][]byte, error) {
	return vaultshamir.Split(
		secret,
		s.Parts,
		s.Threshold,
	)
}

// Combine reconstructs the original secret from at least Threshold valid shares
// via Lagrange polynomial interpolation.
func (s *ShamirManager) Combine(shares [][]byte) ([]byte, error) {
	if len(shares) < s.Threshold {
		return nil, fmt.Errorf(
			"not enough shares: got %d, need %d",
			len(shares),
			s.Threshold,
		)
	}

	return vaultshamir.Combine(shares)
}
