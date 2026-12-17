package nearai

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	verifiedTTL      = 30 * time.Second
	verifiedCapacity = 64
)

type download[K, V comparable] struct {
	key     K
	value   V
	expires time.Time
}

func newDownload[K, V comparable](key K, value V) download[K, V] {
	return download[K, V]{key: key, value: value, expires: time.Now().Add(verifiedTTL)}
}

type flight[K, V comparable] struct {
	done     chan struct{}
	entry    download[K, V]
	err      error
	canceled bool
}

type verifiedCache[K, V comparable] struct {
	mu      sync.Mutex
	entries map[K]download[K, V]
	pending map[K]*flight[K, V]
}

func (c *verifiedCache[K, V]) peek(key K) (download[K, V], bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lookup(key)
}

func (c *verifiedCache[K, V]) lookup(key K) (download[K, V], bool) {
	if entry, ok := c.entries[key]; ok && time.Now().Before(entry.expires) {
		return entry, true
	}
	delete(c.entries, key)
	return download[K, V]{}, false
}

func (c *verifiedCache[K, V]) evict(entry download[K, V]) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[entry.key] == entry {
		delete(c.entries, entry.key)
	}
}

func (c *verifiedCache[K, V]) get(ctx context.Context, key K, load func() (V, error)) (download[K, V], error) {
	return c.getEntry(ctx, key, func() (download[K, V], error) {
		value, err := load()
		if err != nil {
			return download[K, V]{}, err
		}
		return newDownload(key, value), nil
	})
}

// Callers can stop waiting independently. Only the download is shared.
func (c *verifiedCache[K, V]) getEntry(ctx context.Context, key K, load func() (download[K, V], error)) (download[K, V], error) {
	for {
		if err := ctx.Err(); err != nil {
			return download[K, V]{}, err
		}
		c.mu.Lock()
		if entry, ok := c.lookup(key); ok {
			c.mu.Unlock()
			return entry, nil
		}
		f := c.pending[key]
		if f == nil {
			if c.pending == nil {
				c.pending = make(map[K]*flight[K, V])
			}
			f = &flight[K, V]{done: make(chan struct{})}
			c.pending[key] = f
			go func() {
				f.entry, f.err = load()
				f.canceled = ctx.Err() != nil && errors.Is(f.err, ctx.Err())
				c.mu.Lock()
				delete(c.pending, key)
				close(f.done)
				c.mu.Unlock()
			}()
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return download[K, V]{}, ctx.Err()
		case <-f.done:
			if f.canceled {
				continue
			}
			return f.entry, f.err
		}
	}
}

func (c *verifiedCache[K, V]) remember(entry download[K, V]) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.lookup(entry.key); ok || !time.Now().Before(entry.expires) {
		return
	}
	if c.entries == nil {
		c.entries = make(map[K]download[K, V])
	}
	if len(c.entries) >= verifiedCapacity {
		var oldest download[K, V]
		for _, e := range c.entries {
			if oldest.expires.IsZero() || e.expires.Before(oldest.expires) {
				oldest = e
			}
		}
		delete(c.entries, oldest.key)
	}
	c.entries[entry.key] = entry
}
