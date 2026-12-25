package nearai

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
)

// GatewayAttestationFetchOptions selects the Gateway signer and TLS binding.
type GatewayAttestationFetchOptions struct {
	SigningAlgo       SigningAlgo
	DisableTLSBinding bool
}

// ModelAttestationFetchOptions filters model reports by signer or key mode.
type ModelAttestationFetchOptions struct {
	SigningAlgo    SigningAlgo
	SigningAddress string
	KeyMode        string // "ephemeral" selects an attested process key.
}

func nonce() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// An address-only filter accepts either classical address size. With a selected
// algorithm, only that algorithm's address size is valid.
func apiSigningAddress(s SigningIdentity, field string) ([]byte, error) {
	address, err := unhex(s.SigningAddress)
	if err != nil {
		return nil, invalidOption(field, "invalid_hex")
	}
	if s.SigningAlgo == "" {
		if len(address) == 20 || len(address) == 32 {
			return address, nil
		}
	} else if size := s.SigningAlgo.addressSize(); size == 0 {
		return nil, invalidOption("SigningAlgo", "unsupported_value")
	} else if len(address) == size {
		return address, nil
	}
	return nil, invalidOption(field, "wrong_length")
}

func signingQuery(algo SigningAlgo, address string) (url.Values, error) {
	q := url.Values{}
	if algo != "" {
		if algo.addressSize() == 0 {
			return nil, invalidOption("SigningAlgo", "unsupported_value")
		}
		q.Set("signing_algo", string(algo))
	}
	if address != "" {
		if _, err := apiSigningAddress(SigningIdentity{algo, address}, "SigningAddress"); err != nil {
			return nil, err
		}
		q.Set("signing_address", address)
	}
	return q, nil
}

// FetchGatewayAttestation requests Gateway evidence without authentication headers.
func FetchGatewayAttestation(ctx context.Context, opts ClientOptions, query GatewayAttestationFetchOptions) (FetchedGatewayAttestation, error) {
	api, err := newCloudAPI(opts)
	if err != nil {
		return FetchedGatewayAttestation{}, err
	}
	return api.fetchGatewayAttestation(ctx, query.SigningAlgo, "", query.DisableTLSBinding)
}

func (c *cloudAPI) fetchGatewayAttestation(ctx context.Context, algo SigningAlgo, address string, disableTLSBinding bool) (FetchedGatewayAttestation, error) {
	var out FetchedGatewayAttestation
	q, e := signingQuery(algo, address)
	if e != nil {
		return out, e
	}
	n := nonce()
	q.Set("nonce", n)
	q.Set("include_tls_fingerprint", fmt.Sprint(!disableTLSBinding))
	b, fp, e := c.get(ctx, "gateway_attestation", "attestation/report", q)
	if e != nil {
		return out, e
	}
	var raw struct {
		Gateway json.RawMessage   `json:"gateway_attestation"`
		OHTTP   *OHTTPAttestation `json:"ohttp_attestation"`
	}
	if e = json.Unmarshal(b, &raw); e != nil {
		return out, failure("api.invalid_response", e)
	}
	a, e := decodeAttestation(raw.Gateway, false)
	if e != nil {
		return out, e
	}
	if algo.isMLDSA() && a.Signer.SigningAlgo != algo {
		return out, failure("signature.signer_mismatch", nil)
	}
	if !sameHex(a.Nonce, n) {
		return out, detail("api.nonce_mismatch", "resource", "gateway_attestation")
	}
	if a.ReportedQuoteData == "" {
		return out, detail("api.invalid_response", "path", "gateway_attestation.report_data")
	}
	if (a.SPKIFingerprint != "") == disableTLSBinding {
		return out, detail("api.invalid_response", "path", "gateway_attestation.tls_cert_fingerprint")
	}
	if proof := raw.OHTTP; proof != nil {
		if proof.SigningAlgo != Ed25519 {
			return out, detail("api.invalid_response", "path", "ohttp_attestation.signing_algo")
		}
		if _, err := hexSize(proof.SigningKey, 32); err != nil {
			return out, detail("api.invalid_response", "path", "ohttp_attestation.signing_key")
		}
		if _, err := unhex(proof.KeyConfig); err != nil {
			return out, detail("api.invalid_response", "path", "ohttp_attestation.key_config")
		}
		if _, err := hexSize(proof.Signature, 64); err != nil {
			return out, detail("api.invalid_response", "path", "ohttp_attestation.signature")
		}
	}
	if disableTLSBinding {
		fp = ""
	} else if fp == "" {
		return out, failure("binding.spki_fingerprint_required", nil)
	}
	return FetchedGatewayAttestation{a, ClientBinding{Nonce: n, SPKIFingerprint: fp}, raw.OHTTP}, nil
}

// FetchModelAttestations requests reports for one model with a fresh client nonce.
func FetchModelAttestations(ctx context.Context, model string, opts ClientOptions, query ModelAttestationFetchOptions) (FetchedModelAttestations, error) {
	api, err := newCloudAPI(opts)
	if err != nil {
		return FetchedModelAttestations{}, err
	}
	return api.fetchModelAttestations(ctx, model, query)
}

func (c *cloudAPI) fetchModelAttestations(ctx context.Context, model string, o ModelAttestationFetchOptions) (FetchedModelAttestations, error) {
	var out FetchedModelAttestations
	if model == "" {
		return out, invalidOption("model", "missing_model")
	}
	if o.KeyMode != "" && o.KeyMode != "ephemeral" {
		return out, invalidOption("KeyMode", "unsupported_value")
	}
	if o.SigningAlgo.isMLDSA() {
		o.KeyMode = "ephemeral"
	}
	if o.KeyMode == "ephemeral" && o.SigningAlgo == "" {
		o.SigningAlgo = Ed25519
	}
	q, e := signingQuery(o.SigningAlgo, o.SigningAddress)
	if e != nil {
		return out, e
	}
	n := nonce()
	q.Set("nonce", n)
	q.Set("include_tls_fingerprint", "false")
	q.Set("model", model)
	q.Set("provider", "near")
	if o.KeyMode != "" {
		q.Set("key_mode", o.KeyMode)
	}
	b, _, e := c.get(ctx, "model_attestation", "attestation/report", q)
	if e != nil {
		return out, e
	}
	var raw map[string]json.RawMessage
	if e = json.Unmarshal(b, &raw); e != nil || raw == nil {
		return out, failure("api.invalid_response", e)
	}
	var entries []json.RawMessage
	if data, ok := raw["model_attestations"]; ok {
		if e = json.Unmarshal(data, &entries); e != nil || entries == nil {
			return out, failure("api.invalid_response", e)
		}
	}
	var firstDecodeError error
	for _, entry := range entries {
		a, e := decodeAttestation(entry, true)
		if e == nil && o.KeyMode != "ephemeral" && !sameHex(a.Nonce, n) {
			return out, detail("api.nonce_mismatch", "resource", "model_attestation")
		}
		if e == nil && a.SPKIFingerprint != "" {
			e = failure("api.invalid_response", nil)
		}
		if e != nil {
			if o.KeyMode != "ephemeral" {
				return out, e
			}
			if firstDecodeError == nil {
				firstDecodeError = e
			}
			continue
		}
		out.Attestations = append(out.Attestations, a)
	}
	if len(out.Attestations) == 0 && firstDecodeError != nil {
		return out, firstDecodeError
	}
	out.ClientBinding = ClientBinding{Nonce: n}
	if o.KeyMode == "ephemeral" {
		out.ClientBinding.ModelName = model
		out.ClientBinding.KeyMode = o.KeyMode
		out.ClientBinding.SigningAlgo = o.SigningAlgo
	}
	return out, nil
}

func decodeAttestation(data []byte, model bool) (Attestation, error) {
	var a Attestation
	var raw struct {
		Nonce    string          `json:"request_nonce"`
		Algo     SigningAlgo     `json:"signing_algo"`
		Address  string          `json:"signing_address"`
		Dstack   json.RawMessage `json:"dstack_attestation"`
		Quote    string          `json:"intel_quote"`
		EventLog json.RawMessage `json:"event_log"`
		Info     struct {
			VMConfig   any             `json:"vm_config"`
			TCB        json.RawMessage `json:"tcb_info"`
			InstanceID string          `json:"instance_id"`
		} `json:"info"`
		Manager       *ComposeManagerAttestation `json:"compose_manager_attestation"`
		Report        string                     `json:"report_data"`
		PublicKey     string                     `json:"signing_public_key"`
		EncryptionKey string                     `json:"encryption_public_key"`
		GPU           *string                    `json:"nvidia_payload"`
		FP            string                     `json:"tls_cert_fingerprint"`
		Model         string                     `json:"model_name"`
		KeyMode       string                     `json:"key_mode"`
	}
	if e := json.Unmarshal(data, &raw); e != nil {
		return a, failure("api.invalid_response", e)
	}
	if raw.Manager != nil && (raw.Manager.Actions == nil || raw.Manager.Nonce == "" || raw.Manager.IntelQuote == "" || len(raw.Manager.EventLog) == 0 || raw.Manager.ActionsHash == "") {
		return a, failure("api.invalid_response", nil)
	}
	var encoded string
	if json.Unmarshal(raw.Info.TCB, &encoded) == nil {
		raw.Info.TCB = []byte(encoded)
	}
	var tcb struct {
		Compose *string `json:"app_compose"`
	}
	if e := json.Unmarshal(raw.Info.TCB, &tcb); e != nil || tcb.Compose == nil {
		return a, failure("api.invalid_response", e)
	}
	vmConfig, _ := raw.Info.VMConfig.(string)
	var dstack string
	if model && raw.Dstack != nil {
		if err := json.Unmarshal(raw.Dstack, &dstack); err != nil || dstack == "" {
			return a, failure("api.invalid_response", err)
		}
		if raw.EventLog == nil {
			raw.EventLog = json.RawMessage("[]")
		}
	} else if raw.Quote == "" || len(raw.EventLog) == 0 {
		return a, failure("api.invalid_response", nil)
	}
	a = Attestation{
		VMConfig:                  vmConfig,
		ComposeManagerAttestation: raw.Manager,
		Nonce:                     raw.Nonce,
		Signer:                    SigningIdentity{raw.Algo, raw.Address},
		DstackAttestation:         dstack,
		IntelQuote:                raw.Quote,
		EventLog:                  raw.EventLog,
		AppCompose:                *tcb.Compose,
		ReportedQuoteData:         raw.Report,
		SigningPublicKey:          raw.PublicKey,
		EncryptionPublicKey:       raw.EncryptionKey,
		NvidiaPayload:             raw.GPU,
		SPKIFingerprint:           raw.FP,
		ModelName:                 raw.Model,
		KeyMode:                   raw.KeyMode,
		InstanceID:                raw.Info.InstanceID,
	}
	if _, e := hexSize(a.Nonce, 32); e != nil {
		return a, failure("api.invalid_response", e)
	}
	if _, e := signingBytes(a.Signer); e != nil {
		return a, failure("api.invalid_response", e)
	}
	return a, nil
}
