package nearai

import (
	"encoding/hex"

	"filippo.io/edwards25519"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// ModelKey is a model public key for routing and optional end-to-end encryption.
// Use the key returned by VerifyDeployment or authenticate it independently.
type ModelKey struct {
	SigningAlgo SigningAlgo
	PublicKey   string
}

func canonicalModelKey(key ModelKey) (ModelKey, error) {
	public, err := canonicalPublicKeyBytes(key.SigningAlgo, key.PublicKey)
	if err != nil {
		return ModelKey{}, err
	}
	if key.SigningAlgo == ECDSA {
		public = public[1:] // Routing uses X || Y without the SEC1 prefix.
	}
	key.PublicKey = hex.EncodeToString(public)
	return key, nil
}

func canonicalPublicKeyBytes(algo SigningAlgo, publicKey string) ([]byte, error) {
	public, err := unhex(publicKey)
	if err != nil {
		return nil, err
	}
	switch algo {
	case ECDSA:
		if len(public) == 64 {
			public = append([]byte{4}, public...)
		}
		if len(public) != 65 || public[0] != 4 {
			return nil, failure("e2ee.model_public_key_invalid", nil)
		}
		if _, err = secp.ParsePubKey(public); err != nil {
			return nil, err
		}
	case Ed25519:
		if _, err = new(edwards25519.Point).SetBytes(public); err != nil {
			return nil, err
		}
	default:
		return nil, failure("e2ee.model_public_key_invalid", nil)
	}
	return public, nil
}
