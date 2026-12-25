package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestPQModelBinding(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/pq-v4.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm, Model, Pin string
		SigningSize           int    `json:"signing_size"`
		ReportData            string `json:"report_data"`
		TLS                   bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		report, err := hex.DecodeString(c.ReportData)
		if err != nil {
			t.Fatal(err)
		}
		enc := bytes.Repeat([]byte{0x11}, 1216)
		sig := bytes.Repeat([]byte{0x22}, c.SigningSize)
		nonce := bytes.Repeat([]byte{0x33}, 32)
		var tls []byte
		if c.TLS {
			tls = bytes.Repeat([]byte{0x44}, 32)
		}

		verify := func() (string, error) {
			return verifyPQModelBinding(c.Algorithm, c.Model, enc, sig, nonce, tls, report)
		}
		if pin, err := verify(); err != nil || pin != c.Pin {
			t.Fatalf("pin %s: %v", pin, err)
		}
		if !c.TLS {
			a, claims := customSNPFixture(t)
			a.KeyMode, a.ModelName, a.Nonce = "ephemeral", c.Model, hex.EncodeToString(nonce)
			a.Signer = SigningIdentity{SigningAlgo(c.Algorithm), pqDigest(sig)}
			a.SigningPublicKey = hex.EncodeToString(sig)
			a.EncryptionPublicKey = hex.EncodeToString(enc)
			// Match the synthetic envelope to the authenticated report data.
			a.DstackAttestation = strings.Replace(a.DstackAttestation, hex.EncodeToString(claims.ReportData), c.ReportData, 1)
			claims.ReportData = report
			var opts ModelVerificationOptions
			opts.CPU.AMD = func(context.Context, SNPReportEvidence) (SNPReportVerificationResult, error) { return claims, nil }
			binding := ClientBinding{Nonce: a.Nonce, ModelName: c.Model, KeyMode: a.KeyMode, SigningAlgo: a.Signer.SigningAlgo}

			verified, err := VerifyModelAttestation(t.Context(), a, binding, opts)
			if err != nil || verified.ModelKeyID != c.Pin {
				t.Fatalf("custom AMD verification: %v", err)
			}

			a.EncryptionPublicKey = hex.EncodeToString(make([]byte, 1216))
			_, err = VerifyModelAttestation(t.Context(), a, binding, opts)
			requireCode(t, err, "binding.model_public_key_mismatch")
		}

		for _, field := range [][]byte{enc, sig, nonce, report} {
			field[0] ^= 1
			if _, err := verify(); err == nil {
				t.Fatal("accepted modified binding")
			}
			field[0] ^= 1
		}
		sig = sig[1:]
		if _, err := verify(); err == nil {
			t.Fatal("accepted truncated signing key")
		}
	}
}

func TestPQGatewayReceipt(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/pq-gateway.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm       string
		Report, Receipt json.RawMessage
		TLS             string
		Data            string `json:"report_data"`
	}
	if err = json.Unmarshal(data, &cases); err != nil || len(cases) != 2 {
		t.Fatal("invalid fixtures")
	}
	for _, c := range cases {
		var report struct {
			Public  string `json:"signing_public_key"`
			Address string `json:"signing_address"`
			Nonce   string `json:"request_nonce"`
		}
		var receipt struct{ Text, Signature string }
		if json.Unmarshal(c.Report, &report) != nil || json.Unmarshal(c.Receipt, &receipt) != nil {
			t.Fatal("invalid fixture")
		}
		a, q, _ := attestationFixture(t, Ed25519)
		signer := SigningIdentity{SigningAlgo(c.Algorithm), report.Address}
		a.Signer, a.SigningPublicKey = signer, report.Public
		a.Nonce, a.SPKIFingerprint, a.ReportedQuoteData = report.Nonce, c.TLS, c.Data
		q.ReportData, err = hex.DecodeString(c.Data)
		if err != nil {
			t.Fatal(err)
		}

		binding := ClientBinding{Nonce: report.Nonce, SPKIFingerprint: c.TLS}
		opts := GatewayVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
		verified, err := VerifyGatewayAttestation(t.Context(), a, binding, opts)
		if err != nil {
			t.Fatal(err)
		}

		a.SigningPublicKey = "00"
		if _, err = VerifyGatewayAttestation(t.Context(), a, binding, opts); err == nil {
			t.Fatal("accepted wrong binding")
		}

		sig := CompletionSignature{"gateway", receipt.Text, receipt.Signature, signer}
		req, res := []byte{1}, []byte{2}
		if err := VerifyGatewayResponse(req, res, sig, verified, "id"); err != nil {
			t.Fatal(err)
		}
		if VerifyGatewayResponse(req, res, sig, verified) == nil ||
			VerifyGatewayResponse(req, res, sig, verified, "other") == nil ||
			VerifyGatewayResponse(res, req, sig, verified, "id") == nil {
			t.Fatal("accepted a mismatched gateway receipt")
		}
		sig.Kind = "provider_tee"
		if VerifyGatewayResponse(req, res, sig, verified, "id") == nil {
			t.Fatal("accepted model signature")
		}
	}
}

func TestPQReceiptUnavailable(t *testing.T) {
	for _, tc := range []struct {
		input    string
		expected bool
	}{
		{`{"error_code":"unavailable","message":"pending"}`, true},
		{`{"error_code":"unavailable","message":"pending","text":"invalid"}`, false},
		{`{"status":"unavailable","signature":"invalid"}`, false},
	} {
		if unavailableReceipt([]byte(tc.input)) != tc.expected {
			t.Fatal(tc.input)
		}
	}
}

func TestPQInterop(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/pq-interop.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm                           string
		PublicKey                           string `json:"signing_key"`
		RequestFrame                        string `json:"request_frame"`
		Model, Path, Pin, Request, Response string
		Receipt                             json.RawMessage
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, v := range cases {
		var receipt struct {
			Address         string `json:"signing_address"`
			Text, Signature string
		}
		if err = json.Unmarshal(v.Receipt, &receipt); err != nil {
			t.Fatal(err)
		}
		signer := SigningIdentity{SigningAlgo(v.Algorithm), receipt.Address}
		attestation := VerifiedAttestation{Signer: signer, ModelName: v.Model, ModelKeyID: v.Pin, SigningPublicKey: v.PublicKey}
		sig := CompletionSignature{"provider_tee", receipt.Text, receipt.Signature, signer}
		frame, err := hex.DecodeString(v.RequestFrame)
		if err != nil {
			t.Fatal(err)
		}
		original := ModelResponseContext{v.Path, frame[9:25]}
		verify := func(opts ...ModelResponseContext) error {
			return VerifyModelResponse([]byte(v.Request), []byte(v.Response), sig, attestation, opts...)
		}
		if err := verify(original); err != nil {
			t.Fatal(err)
		}
		if verify() == nil || verify(ModelResponseContext{v.Path, make([]byte, 16)}) == nil || verify(ModelResponseContext{"/v1/embeddings", original.RequestNonce}) == nil {
			t.Fatal("accepted incorrect receipt context")
		}

		var fields []any
		if err = json.Unmarshal([]byte(receipt.Text), &fields); err != nil {
			t.Fatal(err)
		}
		encoded, err := pqJSON(fields)
		if err != nil || string(encoded) != receipt.Text {
			t.Fatal("noncanonical UTF-8 transcript")
		}
		sig.SignedText += " "
		if verify(original) == nil {
			t.Fatal("accepted modified receipt")
		}
	}
}

type pqKeyCase struct {
	Model, Pin string
	Algorithm  string
	PublicKey  string `json:"public_key"`
	SigningKey string `json:"signing_key"`
}

func pqKeyCases(t *testing.T) []pqKeyCase {
	t.Helper()
	raw, err := os.ReadFile("../test-fixtures/pq-interop.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []pqKeyCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestStandaloneModelKeys(t *testing.T) {
	for _, tc := range pqKeyCases(t) {
		t.Run(tc.Algorithm, func(t *testing.T) {
			request := func(path string) *http.Request {
				body, _ := json.Marshal(map[string]string{"model": tc.Model})
				req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
				req.Header.Set("X-Client-Pub-Key", "stale")
				return req
			}
			key := ModelKey{SigningAlgo: SigningAlgo(tc.Algorithm), PublicKey: tc.SigningKey}
			keys := key
			keys.EncryptionPublicKey = tc.PublicKey

			prepared, err := PrepareE2EEChatRequest(request("/v1/chat/completions"), keys)
			if err != nil {
				t.Fatal(err)
			}
			h := prepared.Request.Header
			if h.Get("X-Model-Pub-Key") != tc.Pin || h.Get("X-Key-Mode") != "ephemeral" || h.Get("X-Client-Pub-Key") != "" || h.Get("X-Signing-Algo") != tc.Algorithm {
				t.Fatal("incorrect v4 headers")
			}
			original := prepared.ResponseContext()
			if len(original.RequestNonce) != 16 || original.EndpointPath != "/v1/chat/completions" {
				t.Fatal("missing receipt context")
			}
			original.RequestNonce[0] ^= 1
			if bytes.Equal(original.RequestNonce, prepared.ResponseContext().RequestNonce) {
				t.Fatal("nonce is mutable")
			}

			emb, err := PrepareE2EEV4Request(request("/v1/embeddings"), keys, "", "ephemeral")
			if err != nil {
				t.Fatal(err)
			}
			if emb.ResponseContext().EndpointPath != "/v1/embeddings" || bytes.Equal(emb.ResponseContext().RequestNonce, prepared.ResponseContext().RequestNonce) {
				t.Fatal("incorrect embedding context")
			}
			if _, err := emb.DecryptJSON(nil); err == nil {
				t.Fatal("accepted missing ciphertext")
			}
			if _, err := PrepareE2EEChatRequestWithVersion(request("/v1/chat/completions"), keys, E2EEVersion3); err == nil {
				t.Fatal("accepted v3")
			}
			if _, err := PrepareE2EEChatRequest(request("/v1/chat/completions"), key); err == nil {
				t.Fatal("accepted missing encryption key")
			}
			keys.EncryptionPublicKey = tc.SigningKey
			if _, err := PrepareE2EEChatRequest(request("/v1/chat/completions"), keys); err == nil {
				t.Fatal("accepted signing key for encryption")
			}
		})
	}
}

func TestPQStreamControlRecords(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/pq-sse.json")
	if err != nil {
		t.Fatal(err)
	}
	var records map[string]string
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatal(err)
	}
	stream := v4Stream{request: &PreparedE2EERequest{pq: &pqExchange{}, v4OuterStream: true}, endSeen: true, chunkSeq: 1}
	for _, name := range []string{"errorDone", "errorOnly"} {
		if _, err := stream.decrypt([]byte(records[name])); err == nil {
			t.Fatalf("accepted %s as normal completion", name)
		}
	}
	if data, err := stream.decrypt([]byte(records["keepalive"])); err != nil || len(data) != 0 {
		t.Fatal("expected a comment without data")
	}
	if data, err := stream.decrypt([]byte(records["done"])); err != nil || parseSSEFields(data).data != "[DONE]" || stream.finish() != nil {
		t.Fatal("missing terminal marker")
	}
}
