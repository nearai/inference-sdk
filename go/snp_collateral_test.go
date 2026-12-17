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

func TestSNPCollateralFallbackUsesRemainingTime(t *testing.T) {
	for elapsed, want := range map[time.Duration]int{6 * time.Second: 2, 20 * time.Second: 1} {
		synctest.Test(t, func(t *testing.T) {
			var kds snpCollateralClient
			calls := 0
			start := time.Now()
			kds.client.Transport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					time.Sleep(elapsed)
				}
				return &http.Response{StatusCode: 429, Body: http.NoBody}, nil
			})
			_, err := kds.fetch(t.Context(), amdKDSAPIURL+"/crl")
			if err == nil || calls != want || time.Since(start) != elapsed+time.Duration(want-1)*10*time.Second {
				t.Fatalf("first attempt %s, got %d calls in %s, error %v", elapsed, calls, time.Since(start), err)
			}
		})
	}
}

func TestSNPCollateralRetryBudget(t *testing.T) {
	for delay, want := range map[string]int{"0": 2, "30": 1, "invalid": 1} {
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
	crl := newDownload(amdKDSAPIURL+"/vcek/v1/Turin/crl", fixture("turin.crl"))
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
