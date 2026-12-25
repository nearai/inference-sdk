package nearai

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
)

func pqJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func verifyMLDSAReceipt(a VerifiedAttestation, expected []byte, sig CompletionSignature) error {
	if sig.Signer != a.Signer {
		return failure("signature.signer_mismatch", nil)
	}
	if string(expected) != sig.SignedText {
		return failure("signature.payload_mismatch", nil)
	}
	raw, err := hex.DecodeString(a.SigningPublicKey)
	if err != nil {
		return failure("signature.signer_mismatch", err)
	}
	key, err := signingPublicKey(a.Signer, raw)
	if err != nil {
		return err
	}
	signature, err := hex.DecodeString(sig.Signature)
	if err != nil || mldsa.Verify(key, expected, signature, nil) != nil {
		return failure("signature.invalid", err)
	}
	return nil
}

func verifyGatewayReceipt(id string, request, response []byte, sig CompletionSignature, a VerifiedAttestation) error {
	expected, err := pqJSON([]string{
		"nearai-gateway-receipt-v1", string(a.Signer.SigningAlgo), a.Signer.SigningAddress,
		id, hashText(request), hashText(response),
	})
	if err != nil {
		return err
	}
	return verifyMLDSAReceipt(a, expected, sig)
}

func verifyPQModelReceipt(model string, body map[string]json.RawMessage, request, response []byte, signature CompletionSignature, attestation VerifiedAttestation, original []ModelResponseContext) error {
	if len(original) != 1 || len(original[0].RequestNonce) != 16 {
		return detail("input.invalid", "field", "requestNonce")
	}
	path, err := resolveV4EndpointPath(original[0].EndpointPath)
	if err != nil || path == "/v1/completions" || path != original[0].EndpointPath {
		return detail("input.invalid", "field", "endpointPath")
	}
	var ciphertext string
	if model != attestation.ModelName || len(attestation.ModelKeyID) != 130 || json.Unmarshal(body["encrypted_request"], &ciphertext) != nil || ciphertext == "" {
		return failure("signature.payload_mismatch", nil)
	}
	var stream bool
	if raw, ok := body["stream"]; ok && (bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &stream) != nil) {
		return failure("signature.payload_mismatch", nil)
	}

	expected, err := pqJSON([]any{
		"nearai-e2ee-receipt-v1", string(attestation.Signer.SigningAlgo), attestation.Signer.SigningAddress,
		attestation.ModelKeyID[2:], hex.EncodeToString(original[0].RequestNonce), path, model, stream,
		"success", pqDigest(request), pqDigest(response),
	})
	if err != nil {
		return err
	}
	return verifyMLDSAReceipt(attestation, expected, signature)
}
