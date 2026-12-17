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

func (c *snpCollateralClient) fetch(ctx context.Context, url string) (kdsEntry, error) {
	if err := ctx.Err(); err != nil {
		return kdsEntry{}, err
	}
	// A caller can stop waiting without cancelling another report's download.
	ch := c.pending.DoChan(url, func() (any, error) {
		c.mu.Lock()
		cached := c.cache[url]
		c.mu.Unlock()
		if time.Now().Before(cached.expires) {
			return cached, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		value, err := c.download(ctx, url)
		if err != nil {
			return nil, err
		}
		return kdsEntry{url: url, value: value, expires: time.Now().Add(kdsCacheTTL)}, nil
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

func (c *snpCollateralClient) download(ctx context.Context, url string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	response, err := c.client.Do(request)
	if err != nil {
		return "", err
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
				return "", ctx.Err()
			case <-time.After(delay):
			}
			response, err = c.client.Do(request)
			if err != nil {
				return "", err
			}
		}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("AMD KDS returned %s", response.Status)
	}
	body, err := readBounded(response.Body, 1<<20)
	return hex.EncodeToString(body), err
}
