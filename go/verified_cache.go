package nearai

import (
	"context"
	"sync"
	"time"
)

const (
	verifiedTTL      = 30 * time.Second
	verifiedCapacity = 64
)

type download[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
}

type flight[K comparable, V any] struct {
	done  chan struct{}
	entry download[K, V]
	err   error
}

type verifiedCache[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]download[K, V]
	pending map[K]*flight[K, V]
}

// Concurrent callers share the download but verify their own evidence.
func (c *verifiedCache[K, V]) get(ctx context.Context, key K, load func() (V, error)) (download[K, V], error) {
	for {
		if err := ctx.Err(); err != nil {
			return download[K, V]{}, err
		}
		c.mu.Lock()
		if entry, ok := c.entries[key]; ok && time.Now().Before(entry.expires) {
			c.mu.Unlock()
			return entry, nil
		}
		delete(c.entries, key)
		if active := c.pending[key]; active != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return download[K, V]{}, ctx.Err()
			case <-active.done:
				if active.err == context.Canceled || active.err == context.DeadlineExceeded {
					continue
				}
				return active.entry, active.err
			}
		}
		if c.pending == nil {
			c.pending = make(map[K]*flight[K, V])
		}
		f := &flight[K, V]{done: make(chan struct{})}
		c.pending[key] = f
		c.mu.Unlock()

		value, err := load()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		f.entry = download[K, V]{key: key, value: value, expires: time.Now().Add(verifiedTTL)}
		f.err = err
		c.mu.Lock()
		delete(c.pending, key)
		close(f.done)
		c.mu.Unlock()
		return f.entry, f.err
	}
}

func (c *verifiedCache[K, V]) remember(entry download[K, V]) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !time.Now().Before(entry.expires) {
		return
	}
	if _, ok := c.entries[entry.key]; ok {
		return
	}
	if c.entries == nil {
		c.entries = make(map[K]download[K, V])
	}
	if len(c.entries) >= verifiedCapacity {
		var oldest download[K, V]
		for _, candidate := range c.entries {
			if oldest.expires.IsZero() || candidate.expires.Before(oldest.expires) {
				oldest = candidate
			}
		}
		delete(c.entries, oldest.key)
	}
	c.entries[entry.key] = entry
}
