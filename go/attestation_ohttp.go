package nearai

import (
	"bytes"
	"crypto/ed25519"
)

func VerifyOHTTPKeyConfig(a OHTTPAttestation, signer SigningIdentity) ([]byte, error) {
	if a.SigningAlgo != Ed25519 || signer.SigningAlgo != Ed25519 {
		return nil, failure("ohttp.signer_mismatch", nil)
	}
	key, err := verificationInputHex(a.SigningKey, "ohttpAttestation.signingKey", ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	authenticated, err := verificationInputHex(signer.SigningAddress, "signer.signingAddress", ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(key, authenticated) {
		return nil, failure("ohttp.signer_mismatch", nil)
	}
	config, err := verificationHex(a.KeyConfig, "ohttpAttestation.keyConfig")
	if err != nil {
		return nil, err
	}
	sig, err := verificationHex(a.Signature, "ohttpAttestation.signature")
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, config, sig) {
		return nil, failure("ohttp.signature_invalid", nil)
	}
	return config, nil
}
