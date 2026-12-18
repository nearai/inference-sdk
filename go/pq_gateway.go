package nearai

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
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

func verifyGatewayReceipt(id string, request, response []byte, sig CompletionSignature, a VerifiedAttestation) error {
	if sig.Kind != "gateway" {
		return failure("signature.kind_mismatch", nil)
	}
	if sig.Signer != a.Signer {
		return failure("signature.signer_mismatch", nil)
	}
	raw, err := hex.DecodeString(a.SigningPublicKey)
	if err != nil {
		return failure("signature.signer_mismatch", err)
	}
	key, err := signingPublicKey(a.Signer, raw)
	if err != nil {
		return err
	}
	expected, err := pqJSON([]string{
		"nearai-gateway-receipt-v1", string(a.Signer.SigningAlgo), a.Signer.SigningAddress,
		id, hashText(request), hashText(response),
	})
	if err != nil || string(expected) != sig.SignedText {
		return failure("signature.payload_mismatch", err)
	}
	signature, err := hex.DecodeString(sig.Signature)
	if err != nil || mldsa.Verify(key, expected, signature, nil) != nil {
		return failure("signature.invalid", err)
	}
	return nil
}
