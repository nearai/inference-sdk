package nearai

import (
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

	"github.com/nearai/inference-sdk/go/internal/wasm"
)

func TestSuppliedSNPCollateralVerifiesBothCertificateSourcesWithoutKDS(t *testing.T) {
	previous := amdKDS.client.Transport
	t.Cleanup(func() { amdKDS.client.Transport = previous })
	amdKDS.client.Transport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected KDS request")
		return nil, context.Canceled
	})
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	const dir = "../rs/src/dstack/fixtures/"
	detached := read(dir + "turin.scale")
	embedded := read("../test-fixtures/turin-with-chain.scale")
	crl := read(dir + "turin.crl")
	vcek := read(dir + "turin-vcek.pem")
	chain := read("../rs/src/snp/turin-ask.der")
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
			claims, err := verifySNPReport(t.Context(), raw, proof, &ModelCollateral{CPU: &tc.cpu}, func() time.Time { return time.Unix(tc.now, 0) })
			if tc.want != "" {
				requireCode(t, err, tc.want)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if claims["report_data"] != hex.EncodeToString(detached[0x54:0x94]) {
				t.Fatal("unexpected report data")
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
		entry := kdsEntry{url: amdKDSAPIURL + "/vcek/v1/Turin/chip", value: "6f6b", expires: time.Now().Add(kdsCacheTTL)}
		time.AfterFunc(time.Second, func() { kds.cacheVerified(entry) })
		got, err := kds.fetch(t.Context(), entry.url)
		if err != nil || got != entry || calls.Load() != 1 {
			t.Fatalf("got %v, err %v, requests %d", got, err, calls.Load())
		}
	})
}

func TestSNPCollateralRetryBudget(t *testing.T) {
	for delay, want := range map[string]int{"0": 2, "60": 1, "invalid": 1} {
		var calls int
		var kds snpCollateralClient
		kds.client.Transport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {delay}}, Body: http.NoBody}, nil
		})
		if _, err := kds.fetch(t.Context(), amdKDSAPIURL+"/vcek/v1/Turin/crl"); err == nil || calls != want {
			t.Fatalf("delay %s: %d requests, error %v", delay, calls, err)
		}
	}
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
	crl := kdsEntry{
		url:     amdKDSAPIURL + "/vcek/v1/Turin/crl",
		value:   fixture("turin.crl"),
		expires: time.Now().Add(kdsCacheTTL),
	}
	req := map[string]any{
		"op":          "verify_snp_report",
		"attestation": fixture("turin.scale"),
		"crl":         crl.value,
		"vcek":        fixture("turin-vcek.pem"),
		"chain":       fixture("../../snp/turin-ask.der"),
		"now":         nextUpdate - 1,
	}
	var claims map[string]string
	if err := wasm.RunSNPTDX(t.Context(), req, &claims); err != nil {
		t.Fatal(err)
	}
	var kds snpCollateralClient
	kds.client.Transport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("new"))}, nil
	})
	kds.cacheVerified(crl)
	req["now"] = nextUpdate
	err := wasm.RunSNPTDX(t.Context(), req, &claims)
	if err == nil {
		t.Fatal("expired CRL accepted")
	}
	kds.evictExpiredCRL(crl, err)
	fresh, fetchErr := kds.fetch(t.Context(), crl.url)
	if fetchErr != nil || fresh.value != "6e6577" {
		t.Fatalf("CRL not refreshed: %v", fetchErr)
	}
	kds.cacheVerified(fresh)
	kds.evictExpiredCRL(crl, err)
	if got, ok := kds.cached(crl.url); !ok || got != fresh {
		t.Fatal("late failure evicted replacement CRL")
	}
}
