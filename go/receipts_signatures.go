package nearai

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func hashText(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// ModelResponseContext contains the original route and 16-byte nonce
// retained when sealing an encrypted request.
type ModelResponseContext struct {
	EndpointPath string
	RequestNonce []byte
}

// VerifyModelResponse requires the original request context for ML-DSA receipts.
func VerifyModelResponse(request, response []byte, signature CompletionSignature, attestation VerifiedAttestation, original ...ModelResponseContext) error {
	if signature.Kind != "provider_tee" {
		return signatureKindMismatch("provider_tee", signature.Kind)
	}
	var body map[string]json.RawMessage
	// Ignore a UTF-8 BOM only for model lookup. Hash the complete wire request.
	err := json.Unmarshal(bytes.TrimPrefix(request, []byte("\xef\xbb\xbf")), &body)
	var model string
	validEncoding := utf8.Valid(request)
	if err != nil || !validEncoding || json.Unmarshal(body["model"], &model) != nil || model == "" {
		reason := "missing_model"
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) || !validEncoding {
			reason = "invalid_json"
		}
		return &Error{
			Code:    "signature.payload_mismatch",
			Details: map[string]any{"source": "request_model", "reason": reason},
			Cause:   err,
		}
	}
	if attestation.Signer.SigningAlgo.isMLDSA() {
		return verifyPQModelReceipt(model, body, request, response, signature, attestation, original)
	}
	return verifyResponse(signature, model+":"+hashText(request)+":"+hashText(response), attestation.Signer)
}

// VerifyGatewayResponse requires the original lookup ID for ML-DSA receipts.
func VerifyGatewayResponse(request, response []byte, signature CompletionSignature, attestation VerifiedAttestation, responseID ...string) error {
	if signature.Kind != "gateway" {
		return signatureKindMismatch("gateway", signature.Kind)
	}
	if attestation.Signer.SigningAlgo.isMLDSA() {
		if len(responseID) != 1 || strings.TrimSpace(responseID[0]) == "" {
			return detail("input.invalid", "field", "responseID")
		}
		return verifyGatewayReceipt(responseID[0], request, response, signature, attestation)
	}
	return verifyResponse(signature, hashText(request)+":"+hashText(response), attestation.Signer)
}

func signatureKindMismatch(expected, actual string) error {
	return &Error{Code: "signature.kind_mismatch", Details: map[string]any{"expected": expected, "actual": actual}}
}

func receiptHex(value, field string, size int) ([]byte, error) {
	raw, err := unhex(value)
	if err != nil {
		return nil, &Error{Code: "signature.format_invalid", Details: map[string]any{"field": field, "reason": "invalid_hex"}, Cause: err}
	}
	if len(raw) != size {
		return nil, &Error{Code: "signature.format_invalid", Details: map[string]any{"field": field, "reason": "wrong_length", "expectedBytes": size, "actualBytes": len(raw)}}
	}
	return raw, nil
}

func verifyResponse(sig CompletionSignature, text string, signer SigningIdentity) error {
	if sig.SignedText != text {
		return &Error{Code: "signature.payload_mismatch", Details: map[string]any{"source": "signed_payload", "reason": "text_mismatch"}}
	}
	keySize := sig.Signer.SigningAlgo.addressSize()
	if keySize == 0 {
		return failure("input.invalid", nil)
	}
	key, err := receiptHex(sig.Signer.SigningAddress, "signer.signingAddress", keySize)
	if err != nil {
		return err
	}
	switch sig.Signer.SigningAlgo {
	case Ed25519:
		raw, err := receiptHex(sig.Signature, "signature", ed25519.SignatureSize)
		if err != nil {
			return err
		}
		if !ed25519.Verify(key, []byte(text), raw) {
			return failure("signature.invalid", nil)
		}
	case ECDSA:
		raw, err := receiptHex(sig.Signature, "signature", 65)
		if err != nil {
			return err
		}
		var rec byte
		switch v := raw[64]; {
		case v <= 1:
			rec = 27 + v
		case v == 27 || v == 28:
			rec = v
		case v >= 35:
			rec = 27 + (v-35)%2
		default:
			return failure("signature.invalid", nil)
		}
		compact := append([]byte{rec}, raw[:64]...)
		digest := keccak([]byte(fmt.Sprintf("\x19Ethereum Signed Message:\n%d%s", len([]byte(text)), text)))
		pub, _, err := secpecdsa.RecoverCompact(compact, digest)
		if err != nil || !bytes.Equal(keccak(pub.SerializeUncompressed()[1:])[12:], key) {
			return failure("signature.invalid", err)
		}
	default:
		return failure("input.invalid", nil)
	}
	if sig.Signer.SigningAlgo != signer.SigningAlgo || !sameHex(sig.Signer.SigningAddress, signer.SigningAddress) {
		return failure("signature.signer_mismatch", nil)
	}
	return nil
}
