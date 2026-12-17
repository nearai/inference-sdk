package nearai

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"github.com/nearai/inference-sdk/go/internal/httpretry"
)

const kdsRetryDelay = 10 * time.Second

type kdsEntry = download[string, string]

type snpCollateralClient struct {
	client http.Client
	cache  verifiedCache[string, string]
}

var amdKDS = snpCollateralClient{client: http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}}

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
	return c.cache.getEntry(ctx, url, func(ctx context.Context) (kdsEntry, error) {
		ctx, cancel := context.WithTimeout(ctx, httpretry.VerificationTimeout)
		defer cancel()
		return c.download(ctx, url)
	})
}

func (c *snpCollateralClient) download(ctx context.Context, url string) (kdsEntry, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return kdsEntry{}, err
	}
	response, err := c.client.Do(request)
	if err != nil {
		return kdsEntry{}, err
	}
	if response.StatusCode == http.StatusTooManyRequests {
		delay, ok := responseRetryDelay(response)
		if delay == retryBackoff && response.Header.Get("Retry-After") == "" && response.Header.Get("Retry-After-Ms") == "" {
			delay = kdsRetryDelay
		}
		deadline, _ := ctx.Deadline()
		if ok && delay >= 0 && delay < time.Until(deadline) {
			response.Body.Close()
			select {
			case <-ctx.Done():
				return kdsEntry{}, ctx.Err()
			case <-time.After(delay):
			}
			if entry, ok := c.cache.peek(url); ok {
				return entry, nil
			}
			response, err = c.client.Do(request)
			if err != nil {
				return kdsEntry{}, err
			}
		}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return kdsEntry{}, fmt.Errorf("AMD KDS returned %s", response.Status)
	}
	body, err := readBounded(response.Body, 1<<20)
	if err != nil {
		return kdsEntry{}, err
	}
	return newDownload(url, hex.EncodeToString(body)), nil
}
