package nearai

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

func verifierOption[T any](values []T, field string) (T, error) {
	var zero T
	switch len(values) {
	case 0:
		return zero, nil
	case 1:
		return values[0], nil
	default:
		return zero, detail("api.invalid_input", "field", field)
	}
}

func validateVerifierURL(raw, field string, allowQuery bool) error {
	if strings.Contains(raw, "#") || (!allowQuery && strings.Contains(raw, "?")) {
		return &Error{Code: "input.invalid", Details: map[string]any{"field": field, "reason": "invalid_url"}}
	}
	return nil
}

func verifyReportDataClaim(claimedReportData string, authenticatedReportData []byte) error {
	if claimedReportData == "" {
		return nil
	}
	claimed, err := hexSize(claimedReportData, 64)
	if err != nil || !bytes.Equal(claimed, authenticatedReportData) {
		return failure("binding.report_data_mismatch", err)
	}
	return nil
}

func trimHexPrefix(s string) string {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return s[2:]
	}
	return s
}

func unhex(s string) ([]byte, error) {
	s = trimHexPrefix(s)
	if s == "" {
		return nil, fmt.Errorf("empty hex")
	}
	return hex.DecodeString(s)
}

func hexSize(s string, n int) ([]byte, error) {
	b, e := unhex(s)
	if e != nil || len(b) != n {
		return nil, failure("input.invalid", e)
	}
	return b, nil
}

func sameHex(a, b string) bool {
	x, e := unhex(a)
	y, f := unhex(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

func signingBytes(s SigningIdentity) ([]byte, error) {
	switch s.SigningAlgo {
	case Ed25519:
		return hexSize(s.SigningAddress, 32)
	case ECDSA:
		return hexSize(s.SigningAddress, 20)
	default:
		return nil, failure("input.invalid", nil)
	}
}

func keccak(b []byte) []byte { h := sha3.NewLegacyKeccak256(); h.Write(b); return h.Sum(nil) }

func hashText(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// ModelResponseContext contains the original route and 16-byte nonce
// retained when sealing an encrypted request.
type ModelResponseContext struct {
	EndpointPath string
	RequestNonce []byte
}

func VerifyModelResponse(request, response []byte, signature CompletionSignature, attestation VerifiedAttestation, original ...ModelResponseContext) error {
	var body map[string]json.RawMessage
	err := json.Unmarshal(request, &body)
	var model string
	if err != nil || json.Unmarshal(body["model"], &model) != nil || model == "" {
		reason := "missing_model"
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			reason = "invalid_json"
		}
		return &Error{
			Code:    "signature.payload_mismatch",
			Details: map[string]any{"source": "request_model", "reason": reason},
			Cause:   err,
		}
	}
	if attestation.Signer.SigningAlgo.isMLDSA() {
		if len(original) != 1 || len(original[0].RequestNonce) != 16 {
			return detail("input.invalid", "field", "requestNonce")
		}
		path, err := resolveV4EndpointPath(original[0].EndpointPath)
		if err != nil || path != original[0].EndpointPath {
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
		if signature.Kind != "provider_tee" {
			return failure("signature.kind_mismatch", nil)
		}
		if signature.Signer != attestation.Signer {
			return failure("signature.signer_mismatch", nil)
		}
		record := pqRecord{Algorithm: string(attestation.Signer.SigningAlgo), Address: attestation.Signer.SigningAddress, PublicKey: attestation.SigningPublicKey}
		if err := record.setTranscript(attestation.ModelKeyID, original[0].RequestNonce, path, model, stream, request, pqDigest(response)); err != nil {
			return err
		}
		if record.Text != signature.SignedText {
			return failure("signature.payload_mismatch", nil)
		}
		return record.verifySignature(signature.Signature)
	}
	return verifyResponse(signature, "provider_tee", model+":"+hashText(request)+":"+hashText(response), attestation.Signer)
}

// VerifyGatewayResponse requires the original response ID for ML-DSA receipts.
func VerifyGatewayResponse(request, response []byte, signature CompletionSignature, attestation VerifiedAttestation, responseID ...string) error {
	if attestation.Signer.SigningAlgo.isMLDSA() {
		if len(responseID) != 1 || strings.TrimSpace(responseID[0]) == "" {
			return detail("input.invalid", "field", "responseID")
		}
		return verifyGatewayReceipt(responseID[0], request, response, signature, attestation)
	}
	return verifyResponse(signature, "gateway", hashText(request)+":"+hashText(response), attestation.Signer)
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

func verifyResponse(sig CompletionSignature, kind, text string, signer SigningIdentity) error {
	if sig.Kind != kind {
		return failure("signature.kind_mismatch", nil)
	}
	if sig.SignedText != text {
		return failure("signature.payload_mismatch", nil)
	}
	keySize, signatureSize := ed25519.PublicKeySize, ed25519.SignatureSize
	switch sig.Signer.SigningAlgo {
	case Ed25519:
	case ECDSA:
		keySize, signatureSize = 20, 65
	default:
		return failure("input.invalid", nil)
	}
	key, err := receiptHex(sig.Signer.SigningAddress, "signer.signingAddress", keySize)
	if err != nil {
		return err
	}
	raw, err := receiptHex(sig.Signature, "signature", signatureSize)
	if err != nil {
		return err
	}
	switch sig.Signer.SigningAlgo {
	case Ed25519:
		if !ed25519.Verify(key, []byte(text), raw) {
			return failure("signature.invalid", nil)
		}
	case ECDSA:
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
	}
	if sig.Signer.SigningAlgo != signer.SigningAlgo || !sameHex(sig.Signer.SigningAddress, signer.SigningAddress) {
		return failure("signature.signer_mismatch", nil)
	}
	return nil
}

// VerifyGatewayAttestation verifies quote, nonce, deployment measurements and
// (when advertised) the observed TLS peer's SHA-256 SPKI fingerprint.
func VerifyGatewayAttestation(ctx context.Context, a Attestation, b ClientBinding, o VerificationOptions) (VerifiedAttestation, error) {
	v, e := verifyAttestation(ctx, a, b, o, true)
	if e != nil {
		return v, e
	}
	if (a.SPKIFingerprint != "" || (a.Signer.SigningAlgo.isMLDSA() && b.SPKIFingerprint != "")) && !sameHex(a.SPKIFingerprint, b.SPKIFingerprint) {
		return VerifiedAttestation{}, failure("binding.spki_fingerprint_mismatch", nil)
	}
	return v, nil
}

func VerifyModelAttestation(ctx context.Context, a Attestation, b ClientBinding, o VerificationOptions) (VerifiedAttestation, error) {
	if a.SPKIFingerprint != "" {
		return VerifiedAttestation{}, failure("input.invalid", nil)
	}
	if b.KeyMode == "ephemeral" {
		algo := b.SigningAlgo
		if algo == "" {
			algo = Ed25519
		}
		if a.KeyMode != b.KeyMode || a.ModelName != b.ModelName || b.ModelName == "" ||
			a.Signer.SigningAlgo != algo || a.SigningPublicKey == "" {
			return VerifiedAttestation{}, failure("binding.model_public_key_mismatch", nil)
		}
		return verifyAttestationWithModel(ctx, a, b, o, false, b.ModelName)
	}
	if b.SigningAlgo.isMLDSA() || a.Signer.SigningAlgo.isMLDSA() {
		return VerifiedAttestation{}, failure("input.invalid", nil)
	}
	return verifyAttestation(ctx, a, b, o, false)
}

// VerifyDirectModelAttestation authenticates an individual direct model report.
// Its fingerprint is quote-bound but is not a claim about the observed TLS peer.
func VerifyDirectModelAttestation(ctx context.Context, a Attestation, b ClientBinding, o VerificationOptions) (VerifiedAttestation, error) {
	return verifyAttestation(ctx, a, b, o, false)
}

func verifyAttestation(ctx context.Context, a Attestation, b ClientBinding, o VerificationOptions, gateway bool) (VerifiedAttestation, error) {
	if b.KeyMode != "" || a.KeyMode != "" {
		return VerifiedAttestation{}, failure("input.invalid", nil)
	}
	return verifyAttestationWithModel(ctx, a, b, o, gateway, "")
}

func ephemeralModelBinding(key []byte, model string, algo SigningAlgo, tls ...[]byte) [32]byte {
	domain := "nearai-ephemeral-ed25519-model-key-v1\x00"
	if algo == ECDSA {
		domain = "nearai-ephemeral-ecdsa-model-key-v1\x00"
	}
	data := append([]byte(domain), key...)
	data = binary.BigEndian.AppendUint32(data, uint32(len(model)))
	data = append(data, model...)
	if len(tls) > 0 && tls[0] != nil {
		data = append(data, 1)
		return sha256.Sum256(append(data, tls[0]...))
	}
	return sha256.Sum256(append(data, 0))
}

func verifyAttestationWithModel(ctx context.Context, a Attestation, b ClientBinding, o VerificationOptions, gateway bool, ephemeralModel string) (VerifiedAttestation, error) {
	var v VerifiedAttestation
	nonce, e := hexSize(b.Nonce, 32)
	if e != nil {
		return v, e
	}
	if !sameHex(a.Nonce, b.Nonce) {
		return v, failure("binding.nonce_mismatch", nil)
	}
	pqGateway := gateway && a.Signer.SigningAlgo.isMLDSA()
	pqModel := !gateway && ephemeralModel != "" && a.Signer.SigningAlgo.isMLDSA()
	var signer []byte
	if pqGateway {
		if a.ReportedQuoteData == "" {
			return v, failure("binding.report_data_mismatch", nil)
		}
		if b.SigningAlgo != "" && b.SigningAlgo != a.Signer.SigningAlgo {
			return v, failure("signature.signer_mismatch", nil)
		}
	} else if !pqModel {
		signer, e = signingBytes(a.Signer)
		if e != nil {
			return v, e
		}
	}
	o.applyLegacyVerifiers()
	var managerOptions *VerificationOptions
	if o.Collateral != nil {
		managerOptions, e = o.useCollateral(a, b.Nonce, gateway)
		if e != nil {
			return v, e
		}
	} else if !gateway {
		managerOptions = &o
	}
	var q QuoteVerificationResult
	var events runtimeEvidence
	envelope := !gateway && a.DstackAttestation != ""
	if envelope {
		q, events, e = verifyModelHardware(ctx, a, o)
	} else {
		q, e = verifyQuote(ctx, a.IntelQuote, o)
	}
	if e != nil {
		return v, e
	}
	if !pqGateway && !pqModel && !bytes.Equal(nonce, q.ReportData[32:]) {
		return v, failure("binding.nonce_mismatch", nil)
	}
	if err := verifyReportDataClaim(a.ReportedQuoteData, q.ReportData); err != nil {
		return v, err
	}
	binding := make([]byte, 32)
	copy(binding, signer)
	var publicKey []byte
	var modelKeyID string
	if pqModel {
		publicKey, e = hex.DecodeString(a.SigningPublicKey)
		if e != nil || pqDigest(publicKey) != a.Signer.SigningAddress {
			return v, failure("binding.model_public_key_mismatch", e)
		}
		encryption, err := hex.DecodeString(a.EncryptionPublicKey)
		if err != nil {
			return v, failure("binding.model_public_key_mismatch", err)
		}
		var tls []byte
		if b.SPKIFingerprint != "" {
			tls, err = hexSize(b.SPKIFingerprint, 32)
			if err != nil {
				return v, err
			}
		}
		modelKeyID, e = verifyPQModelBinding(string(a.Signer.SigningAlgo), ephemeralModel, encryption, publicKey, nonce, tls, q.ReportData)
		if e != nil {
			return v, failure("binding.model_public_key_mismatch", e)
		}
	} else if pqGateway {
		publicKey, e = hex.DecodeString(a.SigningPublicKey)
		if e != nil {
			return v, failure("binding.report_data_mismatch", e)
		}
		if err := verifyGatewayKeyBinding(a, publicKey, nonce, q.ReportData); err != nil {
			return v, err
		}
	} else if ephemeralModel != "" {
		publicKey, e = verifyAttestedPublicKey(a, signer)
		if e != nil {
			return v, e
		}
		h := ephemeralModelBinding(publicKey, ephemeralModel, a.Signer.SigningAlgo)
		binding = h[:]
	} else if a.SPKIFingerprint != "" {
		fp, e := hexSize(a.SPKIFingerprint, 32)
		if e != nil {
			return v, e
		}
		h := sha256.Sum256(append(signer, fp...))
		binding = h[:]
	}
	if !pqGateway && !pqModel && !bytes.Equal(binding, q.ReportData[:32]) {
		return v, failure("binding.report_data_mismatch", nil)
	}
	if !envelope {
		events, e = verifyDstackDeployment(a.AppCompose, a.EventLog, q)
		if e != nil {
			return v, e
		}
	}
	v = VerifiedAttestation{
		BootMeasurements:     q.BootMeasurements,
		Report:               a,
		Signer:               a.Signer,
		TCBStatus:            q.TCBStatus,
		AdvisoryIDs:          append([]string(nil), q.AdvisoryIDs...),
		Deployment:           MeasuredDeployment{AppCompose: a.AppCompose, RuntimeMeasurements: events.measurements()},
		DeploymentProvenance: "not_checked",
		SPKIFingerprint:      a.SPKIFingerprint,
		ModelName:            a.ModelName,
		InstanceID:           a.InstanceID,
		SigningPublicKey:     hex.EncodeToString(publicKey),
		ModelKeyID:           modelKeyID,
	}
	if managerOptions != nil && a.ComposeManagerAttestation != nil {
		model := modelBoot{appCompose: a.AppCompose, registers: q.BootMeasurements, events: events}
		v.Deployment.ComposeManager, e = verifyComposeManager(ctx, *a.ComposeManagerAttestation, model, b.Nonce, *managerOptions)
		if e != nil {
			return VerifiedAttestation{}, e
		}
	}
	v.DeploymentProvenance, e = runDeploymentVerifier(ctx, v.Deployment, o.DeploymentVerifier)
	if e != nil {
		return VerifiedAttestation{}, e
	}
	if gateway {
		return v, ctx.Err()
	}
	return verifyModelEvidence(ctx, a, b, o, v, signer)
}

func verifyModelEvidence(ctx context.Context, a Attestation, b ClientBinding, o VerificationOptions, v VerifiedAttestation, signer []byte) (VerifiedAttestation, error) {
	v.GPUEvidence = "not_provided"
	if a.NvidiaPayload == nil {
		if o.Policy.RequireGPUEvidence {
			return VerifiedAttestation{}, failure("policy.gpu_evidence_required", nil)
		}
	} else {
		var p struct {
			Nonce string `json:"nonce"`
		}
		if json.Unmarshal([]byte(*a.NvidiaPayload), &p) != nil || !sameHex(p.Nonce, b.Nonce) {
			return VerifiedAttestation{}, failure("binding.nonce_mismatch", nil)
		}
		gpu := o.GPU.NVIDIA
		if gpu == nil {
			gpu = CreateDefaultNVIDIAGPUVerifier()
		}
		if e := gpu(ctx, *a.NvidiaPayload); e != nil {
			return VerifiedAttestation{}, e
		}
		v.GPUEvidence = "verified"
	}
	if a.SigningPublicKey != "" && v.SigningPublicKey == "" {
		key, err := verifyAttestedPublicKey(a, signer)
		if err != nil {
			return VerifiedAttestation{}, err
		}
		v.SigningPublicKey = hex.EncodeToString(key)
	}
	return v, ctx.Err()
}

func verifyAttestedPublicKey(a Attestation, signer []byte) ([]byte, error) {
	key, err := unhex(a.SigningPublicKey)
	if err != nil {
		return nil, err
	}
	switch a.Signer.SigningAlgo {
	case Ed25519:
		if !bytes.Equal(key, signer) {
			return nil, failure("binding.model_public_key_mismatch", nil)
		}
	case ECDSA:
		if len(key) == 64 {
			key = append([]byte{4}, key...)
		}
		parsed, err := secp.ParsePubKey(key)
		if err != nil || len(key) != 65 ||
			!bytes.Equal(keccak(parsed.SerializeUncompressed()[1:])[12:], signer) {
			return nil, failure("binding.model_public_key_mismatch", err)
		}
		key = key[1:]
	}
	return key, nil
}

func verifyDstackDeployment(appCompose string, log json.RawMessage, q QuoteVerificationResult) (runtimeEvidence, error) {
	compose := sha256.Sum256([]byte(appCompose))
	if q.MRConfigID[0] != 1 || !bytes.Equal(q.MRConfigID[1:33], compose[:]) {
		return runtimeEvidence{}, failure("measurement.app_compose_mrconfigid_mismatch", nil)
	}
	return replayEvents(log, q.RTMR3, compose)
}

func runDeploymentVerifier(ctx context.Context, deployment MeasuredDeployment, verifier DeploymentVerifier) (string, error) {
	if verifier == nil {
		return "not_checked", nil
	}
	if err := verifier(ctx, deployment); err != nil {
		return "", failure("provenance.verification_failed", err)
	}
	return "verified", nil
}

func replayEvents(raw json.RawMessage, expected []byte, compose [32]byte) (runtimeEvidence, error) {
	var result runtimeEvidence
	var encoded string
	if json.Unmarshal(raw, &encoded) == nil {
		raw = []byte(encoded)
	}
	var entries []struct {
		IMR     *uint32 `json:"imr"`
		Type    uint32  `json:"event_type"`
		Event   string  `json:"event"`
		Payload string  `json:"event_payload"`
		Digest  *string `json:"digest"`
	}
	if json.Unmarshal(raw, &entries) != nil || entries == nil {
		return result, failure("measurement.event_log_invalid", nil)
	}
	replay := make([]byte, 48)
	boot := true
	hasEvents := false
	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.IMR == nil || entry.Digest == nil {
			return result, failure("measurement.event_log_invalid", nil)
		}
		if *entry.IMR != 3 {
			continue
		}
		hasEvents = true
		if entry.Type != 0x08000001 || strings.Contains(entry.Event, ":") {
			return result, failure("measurement.event_log_invalid", nil)
		}
		payload, err := hex.DecodeString(trimHexPrefix(entry.Payload))
		if err != nil {
			return result, failure("measurement.event_log_invalid", err)
		}
		data := binary.LittleEndian.AppendUint32(nil, entry.Type)
		data = append(data, ":"+entry.Event+":"...)
		digest := sha512.Sum384(append(data, payload...))
		if *entry.Digest != "" && !sameHex(*entry.Digest, hex.EncodeToString(digest[:])) {
			return result, failure("measurement.event_log_invalid", nil)
		}
		h := sha512.Sum384(append(replay, digest[:]...))
		replay = h[:]
		if !boot {
			continue
		}
		if seen[entry.Event] {
			return result, failure("measurement.event_log_invalid", nil)
		}
		switch entry.Event {
		case "system-ready":
			boot = false
		case "instance-id":
			if len(payload) == 20 {
				result.InstanceID = hex.EncodeToString(payload)
			}
		case "mr-kms":
			result.MRKMS = &entry.Payload
		case "app-id":
			result.AppID = &entry.Payload
		case "os-image-hash":
			result.OSImageHash = &entry.Payload
		case "compose-hash":
			result.ComposeHash = entry.Payload
		default:
			continue
		}
		seen[entry.Event] = true
	}
	if !hasEvents {
		return result, detail("measurement.rtmr3_mismatch", "reason", "no_events")
	}
	if boot {
		return result, detail("measurement.rtmr3_mismatch", "reason", "missing_system_ready")
	}
	if !bytes.Equal(replay, expected) {
		return result, detail("measurement.rtmr3_mismatch", "reason", "replay_mismatch")
	}
	if seen["compose-hash"] && !sameHex(result.ComposeHash, hex.EncodeToString(compose[:])) {
		return result, failure("measurement.app_compose_mrconfigid_mismatch", nil)
	}
	return result, nil
}

func VerifyOHTTPKeyConfig(a OHTTPAttestation, signer SigningIdentity) ([]byte, error) {
	if a.SigningAlgo != Ed25519 || signer.SigningAlgo != Ed25519 || !sameHex(a.SigningKey, signer.SigningAddress) {
		return nil, failure("ohttp.signer_mismatch", nil)
	}
	key, e := hexSize(a.SigningKey, 32)
	if e != nil {
		return nil, e
	}
	config, e := unhex(a.KeyConfig)
	if e != nil {
		return nil, e
	}
	sig, e := hexSize(a.Signature, 64)
	if e != nil || !ed25519.Verify(key, config, sig) {
		return nil, failure("ohttp.signature_invalid", e)
	}
	return config, nil
}

func cpuVerificationError(err error) error {
	var sdk *Error
	if errors.As(err, &sdk) {
		return err
	}
	return failure("quote.verification_failed", err)
}

func verifyQuote(ctx context.Context, intelQuote string, o VerificationOptions) (QuoteVerificationResult, error) {
	verifier := o.CPU.Intel
	if verifier == nil {
		verifier = CreateDefaultIntelCPUVerifier()
	}
	q, e := verifier(ctx, intelQuote)
	if e != nil {
		return QuoteVerificationResult{}, cpuVerificationError(e)
	}
	if len(q.ReportData) != 64 || len(q.MRConfigID) != 48 || len(q.RTMR3) != 48 {
		return QuoteVerificationResult{}, failure("quote.invalid_result", nil)
	}
	validStatus := false
	for _, status := range []string{
		"Unknown",
		"UpToDate",
		"OutOfDate",
		"Revoked",
		"ConfigurationNeeded",
		"SWHardeningNeeded",
		"ConfigurationAndSWHardeningNeeded",
		"OutOfDateConfigurationNeeded",
		"TDRelaunchAdvised",
		"TDRelaunchAdvisedConfigurationNeeded",
	} {
		if q.TCBStatus == status {
			validStatus = true
		}
	}
	if !validStatus {
		return QuoteVerificationResult{}, failure("quote.invalid_result", nil)
	}
	if q.DebugEnabled {
		return QuoteVerificationResult{}, failure("policy.debug_enabled", nil)
	}
	statuses := o.Policy.AcceptedTCBStatuses
	if statuses == nil {
		statuses = []string{"UpToDate", "OutOfDate", "TDRelaunchAdvised"}
	}
	allowed := false
	for _, s := range statuses {
		if s == q.TCBStatus {
			allowed = true
		}
	}
	if !allowed {
		return QuoteVerificationResult{}, detail("policy.tcb_status_not_allowed", "actual", q.TCBStatus)
	}

	return q, nil
}
