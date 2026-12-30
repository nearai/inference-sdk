package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nearai/inference-sdk/go/internal/snp_tdx_verifier"
)

func rejectKDSRequests(t *testing.T) {
	t.Helper()
	previous := amdKDS.client.Transport
	t.Cleanup(func() { amdKDS.client.Transport = previous })
	amdKDS.client.Transport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected KDS request")
		return nil, context.Canceled
	})
}

func readSNPFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSuppliedSNPCollateralVerifiesBothCertificateSourcesWithoutKDS(t *testing.T) {
	rejectKDSRequests(t)
	const dir = "../rs/src/dstack/fixtures/"
	detached := readSNPFixture(t, dir+"turin.scale")
	embedded := readSNPFixture(t, "../test-fixtures/turin-with-chain.scale")
	crl := readSNPFixture(t, dir+"turin.crl")
	vcek := readSNPFixture(t, dir+"turin-vcek.pem")
	chain := readSNPFixture(t, "../rs/src/snp/turin-ask.der")
	const valid = 1797292800
	const expired = 1799456400
	for _, tc := range []struct {
		name string
		raw  []byte
		cpu  AMDSNPCollateral
		now  int64
		want string
	}{
		{"detached", detached, AMDSNPCollateral{CRL: crl, VCEK: vcek, Chain: chain}, valid, ""},
		{"embedded", embedded, AMDSNPCollateral{CRL: crl}, valid, ""},
		{"missing CRL", detached, AMDSNPCollateral{VCEK: vcek, Chain: chain}, valid, "input.invalid"},
		{"missing VCEK", detached, AMDSNPCollateral{CRL: crl, Chain: chain}, valid, "input.invalid"},
		{"missing chain", detached, AMDSNPCollateral{CRL: crl, VCEK: vcek}, valid, "input.invalid"},
		{"both sources", embedded, AMDSNPCollateral{CRL: crl, VCEK: vcek, Chain: chain}, valid, "input.invalid"},
		{"wrong VCEK", detached, AMDSNPCollateral{CRL: crl, VCEK: chain, Chain: chain}, valid, "quote.verification_failed"},
		{"expired CRL", embedded, AMDSNPCollateral{CRL: crl}, expired, "quote.verification_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := hex.EncodeToString(tc.raw)
			proof, err := prepareModel(t.Context(), Attestation{DstackAttestation: raw})
			if err != nil {
				t.Fatal(err)
			}
			var claims SNPReportVerificationResult
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(time.Until(time.Unix(tc.now, 0)))
				claims, err = tc.cpu.localSNPReport(t.Context(), SNPReportEvidence(proof.SNPReport))
			})
			if tc.want != "" {
				requireCode(t, err, tc.want)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(claims.ReportData, detached[0x54:0x94]) ||
				!bytes.Equal(claims.Measurement, detached[0x94:0xc4]) ||
				!bytes.Equal(claims.HostData, detached[0xc4:0xe4]) {
				t.Fatal("unexpected authenticated report fields")
			}
		})
	}
}

func TestSNPCollateralSharedRetryAndVerifiedCacheExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		var kds snpCollateralClient
		kds.client.Transport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{}}
			if calls.Add(1) == 1 {
				resp.StatusCode = 429
				// Without a retry hint, KDS uses the 10-second fallback.
			}
			return resp, nil
		})
		url := amdKDSAPIURL + "/vcek/v1/Turin/chip?fmcSPL=1"
		start := time.Now()
		done := make(chan error, 3)
		fetch := func(ctx context.Context) {
			data, err := kds.fetch(ctx, url)
			if err == nil && data.value != "6f6b" {
				t.Errorf("unexpected collateral %q", data.value)
			}
			done <- err
		}
		ctx, cancel := context.WithCancel(t.Context())
		go fetch(ctx)
		synctest.Wait()
		go fetch(t.Context())
		go fetch(t.Context())
		synctest.Wait()
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatalf("cancellation: %v", err)
		}
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != 2 || time.Since(start) != 10*time.Second {
			t.Fatalf("got %d requests in %s", calls.Load(), time.Since(start))
		}
		// Nothing gets cached until a report verifies.
		entry, err := kds.fetch(t.Context(), url)
		if err != nil || calls.Load() != 3 {
			t.Fatalf("unverified download was reused: %v", err)
		}
		kds.cacheVerified(entry)
		time.Sleep(30*time.Second - time.Millisecond)
		cached, err := kds.fetch(t.Context(), url)
		if err != nil || cached != entry || calls.Load() != 3 {
			t.Fatalf("early cache miss: %v", err)
		}
		kds.cacheVerified(cached)
		time.Sleep(time.Millisecond)
		fetch(t.Context())
		if err := <-done; err != nil || calls.Load() != 4 {
			t.Fatalf("expired response reused: %v", err)
		}
	})
}

func TestSNPCollateralVerifiedDuringBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var kds snpCollateralClient
		var calls atomic.Int32
		kds.client.Transport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"10"}}, Body: http.NoBody}, nil
		})
		entry := newDownload(amdKDSAPIURL+"/vcek/v1/Turin/chip", "6f6b")
		time.AfterFunc(time.Second, func() { kds.cacheVerified(entry) })
		got, err := kds.fetch(t.Context(), entry.key)
		if err != nil || got != entry || calls.Load() != 1 {
			t.Fatalf("got %v, err %v, requests %d", got, err, calls.Load())
		}
	})
}

func TestSNPCollateralRetryBudgetAndRecovery(t *testing.T) {
	// An embedded certificate chain leaves just the CRL to fetch from KDS.
	raw := readSNPFixture(t, "../test-fixtures/turin-with-chain.scale")
	proof, err := snptdxverifier.Prepare(t.Context(), hex.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	evidence := SNPReportEvidence(proof.SNPReport)
	crl := readSNPFixture(t, "../rs/src/dstack/fixtures/turin.crl")
	const base = "https://kds.example/recovery"
	verify := CreateDefaultAMDCPUVerifier(base)
	previous := amdKDS.client.Transport
	t.Cleanup(func() { amdKDS.client.Transport = previous })

	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(1797292800, 0))) // Signed fixture validity window.
		for delay, want := range map[string]int{"0": 2, "60": 1, "invalid": 1} {
			var calls int
			amdKDS.client.Transport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > want {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(crl))}, nil
				}
				return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {delay}}, Body: http.NoBody}, nil
			})
			_, err := verify(t.Context(), evidence)
			failure := requireCode(t, err, "quote.collateral_unavailable")
			if !failure.Retryable || calls != want {
				t.Fatalf("delay %s: %d requests, error %v", delay, calls, err)
			}

			claims, err := verify(t.Context(), evidence)
			if err != nil || !bytes.Equal(claims.ReportData, evidence.Report[0x50:0x90]) || calls != want+1 {
				t.Fatalf("delay %s: recovery after %d requests, error %v", delay, calls, err)
			}
			if entry, ok := amdKDS.cache.peek(base + "/vcek/v1/Turin/crl"); ok {
				amdKDS.cache.evict(entry)
			}
		}
	})
}

func TestSNPCollateralRefetchesExpiredCRL(t *testing.T) {
	fixture := func(name string) string {
		raw, err := os.ReadFile("../rs/src/dstack/fixtures/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(raw)
	}
	const nextUpdate = 1799456400 // turin.crl
	crl := newDownload(amdKDSAPIURL+"/vcek/v1/Turin/crl", fixture("turin.crl"))
	proof, err := snptdxverifier.Prepare(t.Context(), fixture("turin.scale"))
	if err != nil {
		t.Fatal(err)
	}
	collateral := snptdxverifier.Collateral[string]{
		CRL:   crl.value,
		VCEK:  fixture("turin-vcek.pem"),
		Chain: fixture("../../snp/turin-ask.der"),
	}
	if _, err := snptdxverifier.VerifySNPReport(t.Context(), proof.SNPReport, collateral, nextUpdate-1); err != nil {
		t.Fatal(err)
	}
	var kds snpCollateralClient
	kds.client.Transport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("new"))}, nil
	})
	kds.cacheVerified(crl)
	_, err = snptdxverifier.VerifySNPReport(t.Context(), proof.SNPReport, collateral, nextUpdate)
	if err == nil {
		t.Fatal("expired CRL accepted")
	}
	kds.evictExpiredCRL(crl, err)
	fresh, fetchErr := kds.fetch(t.Context(), crl.key)
	if fetchErr != nil || fresh.value != "6e6577" {
		t.Fatalf("CRL not refreshed: %v", fetchErr)
	}
	kds.cacheVerified(fresh)
	kds.evictExpiredCRL(crl, err)
	if got, ok := kds.cache.peek(crl.key); !ok || got != fresh {
		t.Fatal("late failure evicted replacement CRL")
	}
}
