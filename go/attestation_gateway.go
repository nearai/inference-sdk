package nearai

import (
	"context"
	"encoding/hex"
)

// VerifyGatewayAttestation verifies quote, nonce, deployment measurements and
// (when advertised) the observed TLS peer's SHA-256 SPKI fingerprint.
func VerifyGatewayAttestation(ctx context.Context, a Attestation, b ClientBinding, o GatewayVerificationOptions) (VerifiedAttestation, error) {
	var v VerifiedAttestation
	if o.Policy.Deployment != nil {
		return v, unsupportedDeploymentPolicy()
	}
	if b.KeyMode != "" || a.KeyMode != "" {
		return v, failure("input.invalid", nil)
	}
	if b.SigningAlgo != "" && b.SigningAlgo != a.Signer.SigningAlgo && (b.SigningAlgo.isMLDSA() || a.Signer.SigningAlgo.isMLDSA()) {
		return v, failure("signature.signer_mismatch", nil)
	}
	verifier, err := o.intelVerifier()
	if err != nil {
		return v, err
	}
	nonce, signer, err := reportIdentity(a, b)
	if err != nil {
		return v, err
	}
	q, err := verifyQuote(ctx, a.IntelQuote, verifier, o.Policy.AcceptedTCBStatuses)
	if err != nil {
		return v, err
	}
	if err := verifyReportDataClaim(a.ReportedQuoteData, q.ReportData); err != nil {
		return v, err
	}
	var fingerprint, public string
	if a.Signer.SigningAlgo.isMLDSA() {
		key, err := hex.DecodeString(a.SigningPublicKey)
		if err != nil || a.ReportedQuoteData == "" {
			return v, failure("binding.report_data_mismatch", err)
		}
		if err := verifyGatewayKeyBinding(a, key, nonce, q.ReportData); err != nil {
			return v, err
		}
		if (a.SPKIFingerprint != "" || b.SPKIFingerprint != "") && !sameHex(a.SPKIFingerprint, b.SPKIFingerprint) {
			return v, failure("binding.spki_fingerprint_mismatch", nil)
		}
		fingerprint, public = a.SPKIFingerprint, a.SigningPublicKey
	} else {
		fingerprint, err = verifyGatewayBinding(a, b, signer, nonce, q.ReportData)
		if err != nil {
			return v, err
		}
	}
	events, err := verifyDstackDeployment(a.AppCompose, a.EventLog, q)
	if err != nil {
		return v, err
	}
	v = verifiedReport(a, q, events)
	v.SPKIFingerprint, v.SigningPublicKey = fingerprint, public
	if err := o.checkLegacyDeployment(ctx, v.Deployment); err != nil {
		return VerifiedAttestation{}, err
	}
	return v, ctx.Err()
}
