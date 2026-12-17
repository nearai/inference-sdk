package nearai

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nearai/inference-sdk/go/internal/dcap"
)

func TestIntelCollateralScope(t *testing.T) {
	q := &dcap.Quote{CertType: 5, CertChainPEM: "chain A"}
	key := intelCollateralKey("first", q, []byte{1})
	if intelCollateralKey("first", q, []byte{2}) != key {
		t.Fatal("new nonce changed the PCK key")
	}
	if intelCollateralKey("second", q, []byte{1}) == key {
		t.Fatal("shared across endpoints")
	}
	q.CertChainPEM = "chain B"
	if intelCollateralKey("first", q, []byte{1}) == key {
		t.Fatal("shared across PCK chains")
	}
	q.CertType = 2
	if intelCollateralKey("first", q, []byte{1}) == intelCollateralKey("first", q, []byte{2}) {
		t.Fatal("shared PPID lookup across quotes")
	}
}

func TestVerifiedCacheExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache verifiedCache[string, int]
		calls := 0
		get := func() download[string, int] {
			value, err := cache.get(t.Context(), "url", func(context.Context) (int, error) { calls++; return calls, nil })
			if err != nil {
				t.Fatal(err)
			}
			return value
		}
		get()
		entry := get()
		if entry.value != 2 {
			t.Fatal("unverified download was reused")
		}
		cache.remember(entry)
		time.Sleep(30*time.Second - time.Millisecond)
		cache.remember(get())
		if calls != 2 {
			t.Fatal("cache expired early")
		}
		time.Sleep(time.Millisecond)
		if get().value != 3 {
			t.Fatal("cache hit extended the TTL")
		}
	})
}

func TestVerifiedCacheWaiterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache verifiedCache[string, int]
		release := make(chan struct{})
		done := make(chan error, 2)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		go func() {
			_, err := cache.get(ctx, "url", func(shared context.Context) (int, error) {
				if _, ok := shared.Deadline(); ok {
					t.Error("shared download inherited the first caller's deadline")
				}
				<-release
				return 1, nil
			})
			done <- err
		}()
		synctest.Wait()
		go func() {
			_, err := cache.get(t.Context(), "url", func(context.Context) (int, error) {
				t.Error("duplicate download")
				return 2, nil
			})
			done <- err
		}()
		synctest.Wait()
		if err := <-done; err != context.DeadlineExceeded {
			t.Fatalf("waiter: %v", err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestExpiredPCKCRLEvictedBeforeTTL(t *testing.T) {
	raw, err := os.ReadFile("internal/dcap/testdata/tdx_quote")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("internal/dcap/testdata/tdx_quote_collateral.json")
	if err != nil {
		t.Fatal(err)
	}
	var collateral dcap.QuoteCollateralV3
	if err := json.Unmarshal(data, &collateral); err != nil {
		t.Fatal(err)
	}
	key := collateralKey{url: "expiry"}
	entry := newDownload(key, &collateral)
	const nextUpdate = 1752919235
	if _, err := verifyIntelCollateral(t.Context(), raw, entry, nextUpdate-1); err != nil {
		t.Fatal(err)
	}
	if got, ok := intelCollateral.peek(key); !ok || got != entry {
		t.Fatal("valid collateral was not cached")
	}
	_, err = verifyIntelCollateral(t.Context(), raw, entry, nextUpdate+1)
	if _, ok := intelCollateral.peek(key); err == nil || ok {
		t.Fatalf("expired collateral not evicted: %v", err)
	}
}
