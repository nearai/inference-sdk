package nearai

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"
)

const kdsRetryDelay = 10 * time.Second

type kdsEntry = download[string, string]

type snpCollateralClient struct {
	client http.Client
	cache  verifiedCache[string, string]
}

func newSNPCollateralClient() *snpCollateralClient {
	return &snpCollateralClient{client: http.Client{CheckRedirect: noMaterialRedirect}}
}

func (c *snpCollateralClient) cacheVerified(entries ...kdsEntry) {
	for _, entry := range entries {
		c.cache.remember(entry)
	}
}

func (c *snpCollateralClient) evictExpiredCRL(crl kdsEntry, err error) {
	if err.Error() == "AMD CRL outside validity period" {
		c.cache.evict(crl)
	}
}

func (c *snpCollateralClient) fetch(ctx context.Context, url string) (kdsEntry, error) {
	return c.cache.getEntry(ctx, url, func() (kdsEntry, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), materialTimeout)
		defer cancel()
		return c.download(ctx, url)
	})
}

func (c *snpCollateralClient) download(ctx context.Context, url string) (kdsEntry, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return kdsEntry{}, err
	}
	var reused kdsEntry
	var hit bool
	policy := retryPolicy{verification: true, rateLimitDelay: kdsRetryDelay}
	policy.stopIfCached = func() bool {
		reused, hit = c.cache.peek(url)
		return hit
	}
	response, body, err := policy.buffered(&c.client, request, materialRetries, 1<<20)
	if err != nil {
		return kdsEntry{}, err
	}
	if hit {
		return reused, nil
	}
	if response.StatusCode != http.StatusOK {
		return kdsEntry{}, fmt.Errorf("AMD KDS returned HTTP %d", response.StatusCode)
	}
	return newDownload(url, hex.EncodeToString(body)), nil
}
