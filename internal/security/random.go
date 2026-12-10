// Package security contains Runtime-owned primitives that must not depend on
// Panel or Backend security packages.
package security

import (
	"crypto/rand"
	"errors"
	"math/big"
)

const credentialAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// SecureRandom returns exactly n alphanumeric characters from crypto/rand.
// Authentication credentials and lifecycle bearer values fail closed when the
// system CSPRNG is unavailable; there is no predictable fallback.
func SecureRandom(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("secure random length is invalid")
	}
	result := make([]byte, n)
	maximum := big.NewInt(int64(len(credentialAlphabet)))
	for index := range result {
		value, err := rand.Int(rand.Reader, maximum)
		if err != nil {
			return "", err
		}
		result[index] = credentialAlphabet[value.Int64()]
	}
	return string(result), nil
}
