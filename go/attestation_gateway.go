package nearai

import "context"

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
	fingerprint, err := verifyGatewayBinding(a, b, signer, nonce, q.ReportData)
	if err != nil {
		return v, err
	}
	events, err := verifyDstackDeployment(a.AppCompose, a.EventLog, q)
	if err != nil {
		return v, err
	}
	v = verifiedReport(a, q, events)
	v.SPKIFingerprint = fingerprint
	if err := o.checkLegacyDeployment(ctx, v.Deployment); err != nil {
		return VerifiedAttestation{}, err
	}
	return v, ctx.Err()
}
