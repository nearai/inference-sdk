package nearai

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/sync/singleflight"
)

type snpCollateralClient struct {
	client  http.Client
	pending singleflight.Group
}

var amdKDS = snpCollateralClient{client: http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}}

func (c *snpCollateralClient) fetch(ctx context.Context, url string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// A caller can stop waiting without cancelling another report's download.
	ch := c.pending.DoChan(url, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return c.download(ctx, url)
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case result := <-ch:
		if result.Err != nil {
			return "", result.Err
		}
		return result.Val.(string), nil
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
