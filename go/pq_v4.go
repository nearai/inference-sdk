package nearai

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"unicode/utf8"
)

// VerifyPQModelBinding returns the v4 routing pin only if both model keys
// match reportData from an independently authenticated quote.
func VerifyPQModelBinding(algorithm, model string, encryption, signing, nonce, tls, reportData []byte) (string, error) {
	var suite byte
	var size int
	switch algorithm {
	case "ml-dsa-65":
		suite, size = 3, 1952
	case "ml-dsa-87":
		suite, size = 4, 2592
	default:
		return "", errors.New("unsupported PQ signing algorithm")
	}
	if len(encryption) != 1216 || len(signing) != size || len(nonce) != 32 ||
		(tls != nil && len(tls) != 32) || model == "" || !utf8.ValidString(model) || uint64(len(model)) > math.MaxUint32 {
		return "", errors.New("invalid PQ model binding inputs")
	}

	data := []byte("nearai-ephemeral-xwing-" + algorithm + "-model-key-v1\x00")
	data = append(data, encryption...)
	data = append(data, signing...)
	data = binary.BigEndian.AppendUint32(data, uint32(len(model)))
	data = append(data, model...)
	bundle := sha512.Sum512(append([]byte("nearai-e2ee-bundle-v1\x00"), data...))

	if tls == nil {
		data = append(data, 0)
	} else {
		data = append(data, 1)
		data = append(data, tls...)
	}
	digest := sha512.Sum512(append(data, nonce...))
	if !bytes.Equal(reportData, digest[:]) {
		return "", errors.New("PQ model binding mismatch")
	}
	return hex.EncodeToString(append([]byte{suite}, bundle[:]...)), nil
}
