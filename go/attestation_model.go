package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// VerifyModelAttestation verifies one model report and its associated Manager and GPU evidence.
func VerifyModelAttestation(ctx context.Context, a Attestation, b ClientBinding, o ModelVerificationOptions) (VerifiedAttestation, error) {
	var v VerifiedAttestation
	managerOptions, err := o.prepareAttestation(a, b)
	if err != nil {
		return v, err
	}
	nonce, signer, err := reportIdentity(a, b)
	if err != nil {
		return v, err
	}
	q, events, err := verifyModelHardware(ctx, a, o)
	if err != nil {
		return v, err
	}
	if err := verifyReportDataClaim(a.ReportedQuoteData, q.ReportData); err != nil {
		return v, err
	}
	v = verifiedReport(a, q, events)
	if a.Signer.SigningAlgo.isMLDSA() || b.SigningAlgo.isMLDSA() {
		v.ModelKeyID, err = verifyPQModelKeys(a, b, nonce, q.ReportData)
		v.SigningPublicKey = a.SigningPublicKey
	} else {
		var publicKey []byte
		publicKey, err = verifyModelBinding(a, b, signer, nonce, q.ReportData)
		v.SigningPublicKey = hex.EncodeToString(publicKey)
	}
	if err != nil {
		return VerifiedAttestation{}, err
	}
	if managerOptions != nil && a.ComposeManagerAttestation != nil {
		model := modelBoot{appCompose: a.AppCompose, registers: q.BootMeasurements, events: events}
		v.Deployment.ComposeManager, err = verifyComposeManager(ctx, *a.ComposeManagerAttestation, model, b.Nonce, *managerOptions)
		if err != nil {
			return VerifiedAttestation{}, err
		}
	}
	if err := o.checkLegacyDeployment(ctx, v.Deployment); err != nil {
		return VerifiedAttestation{}, err
	}
	return verifyModelGPUEvidence(ctx, a, b, o, v)
}

func ephemeralModelBinding(key []byte, model string, algo SigningAlgo, tls ...[]byte) [32]byte {
	domain := "nearai-ephemeral-" + string(algo) + "-model-key-v1\x00"
	data := append([]byte(domain), key...)
	data = binary.BigEndian.AppendUint32(data, uint32(len(model)))
	data = append(data, model...)
	if len(tls) > 0 && tls[0] != nil {
		data = append(data, 1)
		return sha256.Sum256(append(data, tls[0]...))
	}
	return sha256.Sum256(append(data, 0))
}

func (o *ModelVerificationOptions) prepareAttestation(a Attestation, b ClientBinding) (*ModelVerificationOptions, error) {
	if o.Policy.Deployment != nil {
		return nil, unsupportedDeploymentPolicy()
	}
	if a.SPKIFingerprint != "" || (b.KeyMode != "" && b.KeyMode != "ephemeral") {
		return nil, failure("input.invalid", nil)
	}
	o.applyLegacyVerifiers()
	if o.Collateral != nil {
		return o.useCollateral(a, b.Nonce)
	}
	// The model and its Compose Manager share the same Intel verifier.
	if o.CPU.Intel == nil && a.ComposeManagerAttestation != nil {
		o.CPU.Intel = CreateDefaultIntelCPUVerifier()
	}
	return o, nil
}

func verifyModelGPUEvidence(ctx context.Context, a Attestation, b ClientBinding, o ModelVerificationOptions, v VerifiedAttestation) (VerifiedAttestation, error) {
	v.GPUEvidence = "not_provided"
	if a.NvidiaPayload == nil {
		if o.Policy.RequireGPUEvidence {
			return VerifiedAttestation{}, failure("policy.gpu_evidence_required", nil)
		}
	} else {
		if err := verifyGPUChallenge(*a.NvidiaPayload, b.Nonce); err != nil {
			return VerifiedAttestation{}, err
		}
		gpu := o.GPU.NVIDIA
		if gpu == nil {
			gpu = CreateDefaultNVIDIAGPUVerifier()
		}
		if e := gpu(ctx, *a.NvidiaPayload); e != nil {
			var sdk *Error
			if errors.As(e, &sdk) || errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
				return VerifiedAttestation{}, e
			}
			return VerifiedAttestation{}, &Error{
				Code: "gpu.attestation_rejected", Details: map[string]any{"source": "custom_verifier"}, Cause: e,
			}
		}
		v.GPUEvidence = "verified"
	}
	return v, ctx.Err()
}

func verifyModelBinding(a Attestation, b ClientBinding, signer, nonce, report []byte) ([]byte, error) {
	var publicKey []byte
	if a.SigningPublicKey != "" {
		var err error
		publicKey, err = verifyAttestedPublicKey(a, signer)
		if err != nil {
			return nil, err
		}
	}
	if b.KeyMode == "" {
		if a.KeyMode != "" {
			return nil, failure("binding.model_public_key_mismatch", nil)
		}
		return publicKey, verifySignerBinding(signer, nonce, report)
	}
	algo := b.SigningAlgo
	if algo == "" {
		algo = Ed25519
	}
	if a.KeyMode != "ephemeral" || a.ModelName != b.ModelName || b.ModelName == "" ||
		a.Signer.SigningAlgo != algo || publicKey == nil {
		return nil, failure("binding.model_public_key_mismatch", nil)
	}
	if err := verifyQuoteNonce(report, nonce); err != nil {
		return nil, err
	}
	digest := ephemeralModelBinding(publicKey, b.ModelName, algo)
	if !bytes.Equal(digest[:], report[:32]) {
		return nil, failure("binding.model_public_key_mismatch", nil)
	}
	return publicKey, nil
}

func verifyAttestedPublicKey(a Attestation, signer []byte) ([]byte, error) {
	key, err := verificationHex(a.SigningPublicKey, "attestation.signingPublicKey")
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
		if err != nil || len(key) != 65 || key[0] != 4 ||
			!bytes.Equal(keccak(parsed.SerializeUncompressed()[1:])[12:], signer) {
			return nil, failure("binding.model_public_key_mismatch", err)
		}
		key = key[1:]
	}
	return key, nil
}
