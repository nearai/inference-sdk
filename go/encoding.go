package nearai

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/sha3"
)

func trimHexPrefix(s string) string {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return s[2:]
	}
	return s
}

func unhex(s string) ([]byte, error) {
	s = trimHexPrefix(s)
	if s == "" {
		return nil, fmt.Errorf("empty hex")
	}
	return hex.DecodeString(s)
}

func hexSize(s string, n int) ([]byte, error) {
	b, e := unhex(s)
	if e != nil || len(b) != n {
		return nil, failure("input.invalid", e)
	}
	return b, nil
}

func verificationHex(value, field string) ([]byte, error) {
	raw, err := unhex(value)
	if err != nil {
		return nil, &Error{Code: "input.invalid", Details: map[string]any{"field": field, "reason": "invalid_hex"}}
	}
	return raw, nil
}

func verificationInputHex(value, field string, size int) ([]byte, error) {
	raw, err := verificationHex(value, field)
	if err != nil {
		return nil, err
	}
	if len(raw) != size {
		return nil, &Error{Code: "input.invalid", Details: map[string]any{
			"field": field, "reason": "wrong_length", "expectedBytes": size, "actualBytes": len(raw),
		}}
	}
	return raw, nil
}

func sameHex(a, b string) bool {
	x, e := unhex(a)
	y, f := unhex(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

func keccak(b []byte) []byte { h := sha3.NewLegacyKeccak256(); h.Write(b); return h.Sum(nil) }
