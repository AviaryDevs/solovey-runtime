//go:build shtorm_extended && with_quic

package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"filippo.io/edwards25519"
)

var errInvalidSudokuFixture = errors.New("invalid Sudoku fixture credential")

// Sudoku master/split keys describe client delivery. The serving protocol has
// one public key; distinct splits do not create independently revocable users.
func sudokuMaster(value string) (*edwards25519.Scalar, error) {
	encoded, err := hex.DecodeString(strings.TrimSpace(value))
	defer clear(encoded)
	if err != nil || len(encoded) != 32 {
		return nil, errInvalidSudokuFixture
	}
	master, err := edwards25519.NewScalar().SetCanonicalBytes(encoded)
	if err != nil || master.Equal(edwards25519.NewScalar()) == 1 {
		return nil, errInvalidSudokuFixture
	}
	return master, nil
}

func SudokuPublicKey(value string) (string, error) {
	master, err := sudokuMaster(value)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(edwards25519.NewIdentityPoint().ScalarBaseMult(master).Bytes()), nil
}

func GenerateSudokuMaster() (string, error) {
	var seed [64]byte
	defer clear(seed[:])
	for {
		if _, err := rand.Read(seed[:]); err != nil {
			return "", errInvalidSudokuFixture
		}
		master, err := edwards25519.NewScalar().SetUniformBytes(seed[:])
		if err != nil {
			return "", errInvalidSudokuFixture
		}
		if master.Equal(edwards25519.NewScalar()) != 1 {
			return hex.EncodeToString(master.Bytes()), nil
		}
	}
}

func NormalizeSudokuSplit(value string) (string, error) {
	encoded, err := hex.DecodeString(strings.TrimSpace(value))
	defer clear(encoded)
	if err != nil || len(encoded) != 64 {
		return "", errInvalidSudokuFixture
	}
	left, err := edwards25519.NewScalar().SetCanonicalBytes(encoded[:32])
	if err != nil {
		return "", errInvalidSudokuFixture
	}
	right, err := edwards25519.NewScalar().SetCanonicalBytes(encoded[32:])
	if err != nil || edwards25519.NewScalar().Add(left, right).Equal(edwards25519.NewScalar()) == 1 {
		return "", errInvalidSudokuFixture
	}
	return hex.EncodeToString(encoded), nil
}

func SudokuSplitMatches(value, masterValue string) bool {
	normalized, err := NormalizeSudokuSplit(value)
	if err != nil {
		return false
	}
	master, err := sudokuMaster(masterValue)
	if err != nil {
		return false
	}
	encoded, _ := hex.DecodeString(normalized)
	defer clear(encoded)
	left, _ := edwards25519.NewScalar().SetCanonicalBytes(encoded[:32])
	right, _ := edwards25519.NewScalar().SetCanonicalBytes(encoded[32:])
	return edwards25519.NewScalar().Add(left, right).Equal(master) == 1
}

// SudokuSplitPublicKey verifies a delivered split against the serving identity
// without retaining or requiring the private master after delivery.
func SudokuSplitPublicKey(value string) (string, error) {
	normalized, err := NormalizeSudokuSplit(value)
	if err != nil {
		return "", err
	}
	encoded, _ := hex.DecodeString(normalized)
	defer clear(encoded)
	left, _ := edwards25519.NewScalar().SetCanonicalBytes(encoded[:32])
	right, _ := edwards25519.NewScalar().SetCanonicalBytes(encoded[32:])
	master := edwards25519.NewScalar().Add(left, right)
	return hex.EncodeToString(edwards25519.NewIdentityPoint().ScalarBaseMult(master).Bytes()), nil
}

func SplitSudokuMaster(value string) (string, error) {
	master, err := sudokuMaster(value)
	if err != nil {
		return "", err
	}
	var seed [64]byte
	defer clear(seed[:])
	if _, err := rand.Read(seed[:]); err != nil {
		return "", errInvalidSudokuFixture
	}
	left, err := edwards25519.NewScalar().SetUniformBytes(seed[:])
	if err != nil {
		return "", errInvalidSudokuFixture
	}
	right := edwards25519.NewScalar().Subtract(master, left)
	encoded := append(left.Bytes(), right.Bytes()...)
	defer clear(encoded)
	return hex.EncodeToString(encoded), nil
}
