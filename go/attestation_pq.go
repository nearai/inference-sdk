package nearai

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"unicode/utf8"
)

func (a SigningAlgo) isMLDSA() bool { return a == MLDSA65 || a == MLDSA87 }

func signingPublicKey(signer SigningIdentity, key []byte) (*mldsa.PublicKey, error) {
	params := mldsa.MLDSA65()
	if signer.SigningAlgo == MLDSA87 {
		params = mldsa.MLDSA87()
	} else if signer.SigningAlgo != MLDSA65 {
		return nil, failure("binding.model_public_key_mismatch", nil)
	}
	if pqDigest(key) != signer.SigningAddress {
		return nil, failure("binding.model_public_key_mismatch", nil)
	}
	public, err := mldsa.NewPublicKey(params, key)
	if err != nil {
		return nil, failure("binding.model_public_key_mismatch", nil)
	}
	return public, nil
}

func verifyGatewayKeyBinding(a Attestation, key, nonce, data []byte) error {
	if _, err := signingPublicKey(a.Signer, key); err != nil {
		return failure("binding.report_data_mismatch", err)
	}
	hash := sha512.New()
	hash.Write([]byte("nearai-gateway-key-v1\x00" + string(a.Signer.SigningAlgo) + "\x00"))
	hash.Write(key)
	if a.SPKIFingerprint != "" {
		tls, err := hexSize(a.SPKIFingerprint, 32)
		if err != nil {
			return err
		}
		hash.Write([]byte{1})
		hash.Write(tls)
	} else {
		hash.Write([]byte{0})
	}
	hash.Write(nonce)
	if !bytes.Equal(hash.Sum(nil), data) {
		return failure("binding.report_data_mismatch", nil)
	}
	return nil
}

func pqDigest(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

// verifyPQModelBinding returns the v4 routing pin only if both model keys
// match reportData from an independently authenticated quote.
func verifyPQModelBinding(algorithm, model string, encryption, signing, nonce, tls, reportData []byte) (string, error) {
	data, pin, err := modelBinding(algorithm, model, encryption, signing)
	if err != nil {
		return "", err
	}
	if len(nonce) != 32 || tls != nil && len(tls) != 32 {
		return "", errors.New("invalid PQ model binding inputs")
	}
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
	return hex.EncodeToString(pin), nil
}

// modelBinding encodes a verified key pair for routing and report-data checks.
func modelBinding(algorithm, model string, encryption, signing []byte) ([]byte, []byte, error) {
	var suite byte
	var size int
	switch algorithm {
	case "ml-dsa-65":
		suite, size = 3, 1952
	case "ml-dsa-87":
		suite, size = 4, 2592
	default:
		return nil, nil, errors.New("unsupported PQ signing algorithm")
	}
	if len(encryption) != 1216 || len(signing) != size || model == "" || !utf8.ValidString(model) || uint64(len(model)) > math.MaxUint32 {
		return nil, nil, errors.New("invalid PQ model binding inputs")
	}

	data := []byte("nearai-ephemeral-xwing-" + algorithm + "-model-key-v1\x00")
	data = append(data, encryption...)
	data = append(data, signing...)
	data = binary.BigEndian.AppendUint32(data, uint32(len(model)))
	data = append(data, model...)
	bundle := sha512.Sum512(append([]byte("nearai-e2ee-bundle-v1\x00"), data...))

	return data, append([]byte{suite}, bundle[:]...), nil
}

func verifyPQModelKeys(a Attestation, b ClientBinding, nonce, report []byte) (string, error) {
	if b.KeyMode != "ephemeral" || a.KeyMode != b.KeyMode || b.ModelName == "" || a.ModelName != b.ModelName || a.Signer.SigningAlgo != b.SigningAlgo {
		return "", failure("binding.model_public_key_mismatch", nil)
	}
	public, err := hex.DecodeString(a.SigningPublicKey)
	if err != nil || pqDigest(public) != a.Signer.SigningAddress {
		return "", failure("binding.model_public_key_mismatch", err)
	}
	encryption, err := hex.DecodeString(a.EncryptionPublicKey)
	if err != nil {
		return "", failure("binding.model_public_key_mismatch", err)
	}
	var tls []byte
	if b.SPKIFingerprint != "" {
		tls, err = hexSize(b.SPKIFingerprint, 32)
		if err != nil {
			return "", err
		}
	}
	pin, err := verifyPQModelBinding(string(a.Signer.SigningAlgo), b.ModelName, encryption, public, nonce, tls, report)
	if err != nil {
		return "", failure("binding.model_public_key_mismatch", err)
	}
	return pin, nil
}
