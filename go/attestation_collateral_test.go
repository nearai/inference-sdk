package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestFetchCollateralChecksAllNoncesBeforeNetworking(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		t.Error("nonce failure reached a vendor")
		return &http.Response{StatusCode: 400, Body: http.NoBody}, nil
	})
	a, _, _ := attestationFixture(t, Ed25519)
	a.IntelQuote = hex.EncodeToString(readSNPFixture(t, "../test-fixtures/dcap/tdx_quote"))
	wrong := strings.Repeat("12", 32)
	_, err := FetchGatewayCollateral(t.Context(), a, ClientBinding{Nonce: wrong})
	requireCode(t, err, "binding.nonce_mismatch")
	_, err = FetchModelCollateral(t.Context(), a, ClientBinding{Nonce: wrong})
	requireCode(t, err, "binding.nonce_mismatch")
	a.ComposeManagerAttestation = &ComposeManagerAttestation{Nonce: wrong, IntelQuote: a.IntelQuote}
	_, err = FetchModelCollateral(t.Context(), a, ClientBinding{Nonce: a.Nonce})
	requireCode(t, err, "binding.nonce_mismatch")
	a.ComposeManagerAttestation.Nonce = a.Nonce
	payload := `{"nonce":"` + wrong + `"}`
	a.NvidiaPayload = &payload
	_, err = FetchModelCollateral(t.Context(), a, ClientBinding{Nonce: a.Nonce})
	requireCode(t, err, "binding.nonce_mismatch")
}

func TestFetchIntelCollateralAndVerifierReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(1751328000, 0)))
		a, _, _ := attestationFixture(t, Ed25519)
		a.IntelQuote = hex.EncodeToString(readSNPFixture(t, "../test-fixtures/dcap/tdx_quote"))
		binding := ClientBinding{Nonce: a.Nonce}
		const pccs = "https://pcs.example"
		calls := mockIntelPCS(t, "pcs.example", true)
		material, err := FetchGatewayCollateral(t.Context(), a, binding, CollateralOptions{PCCSURL: pccs})
		if err != nil {
			t.Fatal(err)
		}
		headers := material.CPU.(*IntelTDXCollateral).TCBInfo.Headers
		if len(headers) != 1 || headers.Get("TCB-Info-Issuer-Chain") == "" {
			t.Fatal("archive should retain only the TCB issuer chain")
		}
		if _, err := material.CPU.localQuote(t.Context(), a.IntelQuote); err != nil || calls.Load() != 5 {
			t.Fatalf("offline Intel verification: %v, requests %d", err, calls.Load())
		}
		a.ComposeManagerAttestation = &ComposeManagerAttestation{Nonce: a.Nonce, IntelQuote: a.IntelQuote}
		model, err := FetchModelCollateral(t.Context(), a, binding, CollateralOptions{PCCSURL: pccs})
		if err != nil || model.CPU == nil || model.ComposeManager == nil || calls.Load() != 13 {
			t.Fatalf("model and manager collateral: %v, requests %d", err, calls.Load())
		}
		shared := CreateDefaultIntelCPUVerifier(pccs)
		for _, verifier := range []IntelCPUVerifier{shared, shared, CreateDefaultIntelCPUVerifier(pccs)} {
			if _, err := verifier(t.Context(), a.IntelQuote); err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != 21 {
			t.Fatalf("expected two independent Intel downloads, got %d requests", calls.Load()-13)
		}
	})
}

func TestFetchEmbeddedSNPCollateral(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(1797292800, 0)))
		original := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = original })
		crl := readSNPFixture(t, "../test-fixtures/turin.crl")
		a, _, _ := attestationFixture(t, Ed25519)
		a.DstackAttestation = hex.EncodeToString(readSNPFixture(t, "../test-fixtures/turin-with-chain.scale"))
		calls := 0
		http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.URL.String() != "https://kds.example/vcek/v1/Turin/crl" {
				t.Errorf("unexpected AMD request %s", req.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(crl))}, nil
		})
		materials, err := FetchModelCollateral(t.Context(), a, ClientBinding{Nonce: a.Nonce}, CollateralOptions{KDSURL: "https://kds.example"})
		if err != nil {
			t.Fatal(err)
		}
		cpu, ok := materials.CPU.(*AMDSNPCollateral)
		if !ok || !bytes.Equal(cpu.CRL, crl) || cpu.Chain != nil || cpu.VCEK != nil {
			t.Fatal("expected only AMD CRL for embedded chain")
		}
		proof, err := prepareModel(t.Context(), a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cpu.localSNPReport(t.Context(), SNPReportEvidence(proof.SNPReport)); err != nil || calls != 1 {
			t.Fatalf("offline AMD verification: %v, requests %d", err, calls)
		}
	})
}

func TestAMDModelPropagatesIntelManagerDownloadFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _, _ := attestationFixture(t, Ed25519)
		a.DstackAttestation = hex.EncodeToString(readSNPFixture(t, "../test-fixtures/turin-with-chain.scale"))
		a.ComposeManagerAttestation = &ComposeManagerAttestation{
			Nonce: a.Nonce, IntelQuote: hex.EncodeToString(readSNPFixture(t, "../test-fixtures/dcap/tdx_quote")),
		}
		binding := ClientBinding{Nonce: a.Nonce}
		sources := CollateralOptions{KDSURL: "https://kds.example", PCCSURL: "https://pcs.example"}
		crl := readSNPFixture(t, "../test-fixtures/turin.crl")
		mockIntelPCS(t, "pcs.example", false)
		pcs := http.DefaultTransport
		failManager := false
		var kds, pck int
		http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://kds.example/vcek/v1/Turin/crl" {
				kds++
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(crl))}, nil
			}
			if !failManager {
				return pcs.RoundTrip(req)
			}
			if req.URL.Host != "pcs.example" || req.URL.Path != "/sgx/certification/v4/pckcrl" {
				t.Errorf("unexpected Manager request %s", req.URL)
			}
			pck++
			return &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"1"}}, Body: http.NoBody}, nil
		})
		materials, err := FetchModelCollateral(t.Context(), a, binding, sources)
		if err != nil {
			t.Fatal(err)
		}
		_, amd := materials.CPU.(*AMDSNPCollateral)
		_, intel := materials.ComposeManager.(*IntelTDXCollateral)
		if !amd || !intel {
			t.Fatal("expected AMD model and Intel Manager collateral")
		}
		failManager, kds = true, 0
		_, err = FetchModelCollateral(t.Context(), a, binding, sources)
		requireCode(t, err, "quote.collateral_unavailable")
		if !err.(*Error).Retryable || kds != 1 || pck != 3 {
			t.Fatalf("Manager failure: %v, %d KDS and %d PCK CRL requests", err, kds, pck)
		}
	})
}

func mockIntelPCS(t *testing.T, host string, failOnce bool) *atomic.Int32 {
	t.Helper()
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	fixture := localIntelCollateral(t, url.PathEscape)
	var calls atomic.Int32
	http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
		call := calls.Add(1)
		target := host
		if path.Base(req.URL.Path) == "IntelSGXRootCA.der" {
			target = "certificates.trustedservices.intel.com"
		}
		if req.URL.Host != target || req.Header.Get("Authorization") != "" {
			t.Errorf("unexpected Intel target %s", req.URL.Host)
		}
		var part IntelPCSResponse
		switch path.Base(req.URL.Path) {
		case "pckcrl":
			part = fixture.PCKCRL
		case "tcb":
			if failOnce && call == 2 {
				return &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"0"}}, Body: http.NoBody}, nil
			}
			part = fixture.TCBInfo
		case "identity":
			part = fixture.QEIdentity
		case "rootcacrl":
			part.Body = fixture.RootCACRL
		case "IntelSGXRootCA.der":
			part.Body, _ = hex.DecodeString(string(fixture.RootCACRL))
		default:
			t.Errorf("unexpected material %s", req.URL.Path)
		}
		headers := part.Headers.Clone()
		if headers != nil {
			headers.Set("Set-Cookie", "unrelated")
		}
		return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(bytes.NewReader(part.Body))}, nil
	})
	return &calls
}

func TestClientSharesIntelCollateralOnlyAcrossItsOwnRoles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(1751328000, 0)))
		calls := mockIntelPCS(t, "api.trustedservices.intel.com", false)
		quote := hex.EncodeToString(readSNPFixture(t, "../test-fixtures/dcap/tdx_quote"))
		cloud := newFakeCloud(t)
		cloud.tee = true
		options := InferenceOptions{
			ClientOptions:     ClientOptions{APIKey: "test", BaseURL: "https://cloud.example/v1", HTTPClient: &http.Client{Transport: cloud}},
			DisableTLSBinding: true, AttestationTTL: new(time.Duration),
		}
		var checks atomic.Int32
		newClient := func() *InferenceClient {
			client, err := NewInferenceClient(options)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { client.Close() })
			// Check the signed fixture through each default verifier, then bind the
			// fresh nonce and signer supplied by the in-process Gateway.
			for _, cpu := range []*CPUVerifiers{&client.options.GatewayVerification.CPU, &client.options.ModelVerification.CPU} {
				verify := cpu.Intel
				cpu.Intel = func(ctx context.Context, raw string) (QuoteVerificationResult, error) {
					if _, err := verify(ctx, quote); err != nil {
						return QuoteVerificationResult{}, err
					}
					checks.Add(1)
					return fakeQuote(ctx, raw)
				}
			}
			return client
		}
		first, second := newClient(), newClient()
		for i, client := range []*InferenceClient{first, first, second} {
			if _, err := client.VerifyDeployment(t.Context(), "canonical/model"); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != []int32{4, 4, 8}[i] || checks.Load() != int32(2*(i+1)) {
				t.Fatalf("step %d: got %d PCS requests, %d quote checks", i, calls.Load(), checks.Load())
			}
		}
	})
}

func TestFetchRejectsIncompletePCSAndKDSMaterialWithoutRetry(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusPartialContent} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			original := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = original })
			var calls []string
			http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
				calls = append(calls, req.URL.String())
				var body io.ReadCloser = http.NoBody
				if status == http.StatusPartialContent {
					body = io.NopCloser(strings.NewReader("partial"))
				}
				return &http.Response{StatusCode: status, Body: body}, nil
			})
			a, _, _ := attestationFixture(t, Ed25519)
			a.IntelQuote = hex.EncodeToString(readSNPFixture(t, "../test-fixtures/dcap/tdx_quote"))
			binding := ClientBinding{Nonce: a.Nonce}
			_, err := FetchGatewayCollateral(t.Context(), a, binding)
			requireCode(t, err, "quote.collateral_unavailable")
			if !err.(*Error).Retryable || len(calls) != 1 || !strings.Contains(calls[0], "/pckcrl?") {
				t.Fatalf("unexpected Intel requests or error: %v, %#v", calls, err)
			}
			a.DstackAttestation = hex.EncodeToString(readSNPFixture(t, "../test-fixtures/turin-with-chain.scale"))
			_, err = FetchModelCollateral(t.Context(), a, binding)
			requireCode(t, err, "quote.collateral_unavailable")
			if !err.(*Error).Retryable || len(calls) != 2 || !strings.HasSuffix(calls[1], "/vcek/v1/Turin/crl") {
				t.Fatalf("unexpected AMD requests or error: %v, %#v", calls, err)
			}
		})
	}
}
