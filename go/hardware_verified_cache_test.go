package nearai

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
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
			value, err := cache.get(t.Context(), "url", func() (int, error) { calls++; return calls, nil })
			if err != nil {
				t.Fatal(err)
			}
			return value
		}
		first := get()
		time.Sleep(10 * time.Second)
		second := get()
		if second.value != 2 {
			t.Fatal("unverified download was reused")
		}
		// Verification finishes after both downloads. The older entry expires
		// just as the second result becomes eligible for caching.
		time.Sleep(2 * time.Second)
		crl := newDownload("/crl", 10)
		cache.remember(crl)
		for i := range 62 {
			cache.remember(newDownload(strconv.Itoa(i), i))
		}
		cache.remember(first)
		time.Sleep(18 * time.Second)
		cache.remember(second)
		cache.evict(first) // A late failure must not discard the replacement.
		if cached := get(); cached != second || calls != 2 {
			t.Fatal("expired entry blocked the newer verified download")
		}
		if got, ok := cache.peek("/crl"); !ok || got != crl {
			t.Fatal("replacing expired material evicted another entry")
		}
		time.Sleep(10*time.Second - time.Millisecond)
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

func TestVerifiedCacheEvictsEarliestExpiryEvenIfVerifiedLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache verifiedCache[string, int]
		oldest := newDownload("old", 0)
		time.Sleep(time.Millisecond)
		for i := range 63 {
			cache.remember(newDownload(strconv.Itoa(i), i))
		}
		cache.remember(oldest)
		cache.remember(newDownload("new", 64))
		if _, ok := cache.peek("old"); ok {
			t.Fatal("oldest download was retained at capacity")
		}
		if _, ok := cache.peek("new"); !ok {
			t.Fatal("new download was not cached")
		}
		for i := range 63 {
			if _, ok := cache.peek(strconv.Itoa(i)); !ok {
				t.Fatalf("lost newer download %d", i)
			}
		}
	})
}

func TestVerifiedCacheWaiterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache verifiedCache[string, int]
		release := make(chan struct{})
		done := make(chan error, 2)
		go func() {
			_, err := cache.get(t.Context(), "url", func() (int, error) {
				<-release
				return 1, nil
			})
			done <- err
		}()
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			_, err := cache.get(ctx, "url", func() (int, error) {
				t.Error("duplicate download")
				return 2, nil
			})
			done <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatalf("waiter: %v", err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestExpiredPCKCRLEvictedBeforeTTL(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/dcap/tdx_quote")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../test-fixtures/dcap/tdx_quote_collateral.json")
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
	var intelCollateral intelCache
	if _, err := intelCollateral.verify(t.Context(), raw, entry, nextUpdate-1); err != nil {
		t.Fatal(err)
	}
	if got, ok := intelCollateral.peek(key); !ok || got != entry {
		t.Fatal("valid collateral was not cached")
	}
	_, err = intelCollateral.verify(t.Context(), raw, entry, nextUpdate+1)
	if _, ok := intelCollateral.peek(key); err == nil || ok {
		t.Fatalf("expired collateral not evicted: %v", err)
	}
}
