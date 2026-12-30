package csp

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"strings"
)

// ComputeHashToken returns a quoted CSP source hash token ('sha256-...', 'sha384-...', or 'sha512-...').
func ComputeHashToken(data []byte, algo string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(algo)) {
	case "", "sha256":
		sum := sha256.Sum256(data)
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'", nil
	case "sha384":
		sum := sha512.Sum384(data)
		return "'sha384-" + base64.StdEncoding.EncodeToString(sum[:]) + "'", nil
	case "sha512":
		sum := sha512.Sum512(data)
		return "'sha512-" + base64.StdEncoding.EncodeToString(sum[:]) + "'", nil
	default:
		return "", fmt.Errorf("unsupported hash algorithm %q (expected sha256, sha384, or sha512)", algo)
	}
}
