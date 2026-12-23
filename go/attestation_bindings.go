package nearai

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
)

func verifyReportDataClaim(claimedReportData string, authenticatedReportData []byte) error {
	if claimedReportData == "" {
		return nil
	}
	claimed, err := unhex(claimedReportData)
	if err != nil {
		return &Error{Code: "binding.report_data_invalid", Details: map[string]any{
			"source": "reportedQuoteData", "reason": "invalid_hex", "expectedBytes": 64,
		}}
	}
	if len(claimed) != 64 {
		return reportDataLengthError("reportedQuoteData", len(claimed))
	}
	if !bytes.Equal(claimed, authenticatedReportData) {
		return detail("binding.report_data_mismatch", "source", "reportedQuoteData")
	}
	return nil
}

func reportDataLengthError(source string, actual int) error {
	return &Error{Code: "binding.report_data_invalid", Details: map[string]any{
		"source": source, "reason": "wrong_length", "expectedBytes": 64, "actualBytes": actual,
	}}
}

func verifyReportedNonce(reported, expected, source string) ([]byte, error) {
	nonce, err := verificationInputHex(expected, "nonce", 32)
	if err != nil {
		return nil, err
	}
	field := "attestation.nonce"
	if source == "composeManagerAttestation" {
		field = "composeManagerAttestation.nonce"
	}
	got, err := verificationInputHex(reported, field, 32)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, nonce) {
		return nil, detail("binding.nonce_mismatch", "source", source)
	}
	return nonce, nil
}

func signingBytes(s SigningIdentity) ([]byte, error) {
	switch s.SigningAlgo {
	case Ed25519:
		return verificationInputHex(s.SigningAddress, "attestation.signer.signingAddress", 32)
	case ECDSA:
		return verificationInputHex(s.SigningAddress, "attestation.signer.signingAddress", 20)
	default:
		return nil, failure("input.invalid", nil)
	}
}

func reportIdentity(a Attestation, b ClientBinding) (nonce, signer []byte, err error) {
	nonce, err = verifyReportedNonce(a.Nonce, b.Nonce, "attestationNonce")
	if err != nil {
		return nil, nil, err
	}
	signer, err = signingBytes(a.Signer)
	return nonce, signer, err
}

func verifyQuoteNonce(report, nonce []byte) error {
	if !bytes.Equal(report[32:], nonce) {
		return detail("binding.nonce_mismatch", "source", "quoteReportData")
	}
	return nil
}

func verifySignerBinding(signer, nonce, report []byte) error {
	if err := verifyQuoteNonce(report, nonce); err != nil {
		return err
	}
	var binding [32]byte
	copy(binding[:], signer)
	if !bytes.Equal(binding[:], report[:32]) {
		return detail("binding.report_data_mismatch", "source", "signerBinding")
	}
	return nil
}

func verifyGatewayBinding(a Attestation, b ClientBinding, signer, nonce, report []byte) (string, error) {
	if a.SPKIFingerprint == "" {
		return "", verifySignerBinding(signer, nonce, report)
	}
	if b.SPKIFingerprint == "" {
		return "", failure("binding.spki_fingerprint_required", nil)
	}
	if err := verifyQuoteNonce(report, nonce); err != nil {
		return "", err
	}
	fp, err := verificationInputHex(a.SPKIFingerprint, "attestation.spkiFingerprint", 32)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append(signer, fp...))
	if !bytes.Equal(digest[:], report[:32]) {
		return "", detail("binding.report_data_mismatch", "source", "signerTlsBinding")
	}
	peer, err := verificationInputHex(b.SPKIFingerprint, "clientBinding.spkiFingerprint", 32)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(fp, peer) {
		return "", failure("binding.spki_fingerprint_mismatch", nil)
	}
	return hex.EncodeToString(fp), nil
}
