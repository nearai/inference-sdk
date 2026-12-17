package nearai

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	kdsCacheTTL   = 30 * time.Second
	kdsMaxEntries = 64
	kdsRetryDelay = 10 * time.Second
)

type kdsEntry struct {
	url, value string
	expires    time.Time
}

type snpCollateralClient struct {
	client  http.Client
	pending singleflight.Group
	mu      sync.Mutex
	cache   map[string]kdsEntry
}

var amdKDS = snpCollateralClient{client: http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}}

func (c *snpCollateralClient) cacheVerified(entries ...kdsEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[string]kdsEntry)
	}
	now := time.Now()
	for _, entry := range entries {
		if !now.Before(entry.expires) || now.Before(c.cache[entry.url].expires) {
			continue
		}
		if len(c.cache) >= kdsMaxEntries {
			var oldest kdsEntry
			for _, e := range c.cache {
				if oldest.expires.IsZero() || e.expires.Before(oldest.expires) {
					oldest = e
				}
			}
			delete(c.cache, oldest.url)
		}
		c.cache[entry.url] = entry
	}
}

func (c *snpCollateralClient) evictExpiredCRL(crl kdsEntry, err error) {
	if err.Error() != "AMD CRL outside validity period" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache[crl.url] == crl {
		delete(c.cache, crl.url)
	}
}

func (c *snpCollateralClient) cached(url string) (kdsEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.cache[url]
	return entry, time.Now().Before(entry.expires)
}

func (c *snpCollateralClient) fetch(ctx context.Context, url string) (kdsEntry, error) {
	if err := ctx.Err(); err != nil {
		return kdsEntry{}, err
	}
	// A caller can stop waiting without cancelling another report's download.
	ch := c.pending.DoChan(url, func() (any, error) {
		if entry, ok := c.cached(url); ok {
			return entry, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return c.download(ctx, url)
	})
	select {
	case <-ctx.Done():
		return kdsEntry{}, ctx.Err()
	case result := <-ch:
		if result.Err != nil {
			return kdsEntry{}, result.Err
		}
		return result.Val.(kdsEntry), nil
	}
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
			if entry, ok := c.cached(url); ok {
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
	return kdsEntry{url: url, value: hex.EncodeToString(body), expires: time.Now().Add(kdsCacheTTL)}, nil
}
