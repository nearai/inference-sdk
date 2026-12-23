package nearai

import "net/http"

func (c *inference) pinnedAPI(pin string) (*cloudAPI, error) {
	transport := c.api.http.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	base, _ := transport.(*http.Transport)
	if base == nil {
		return nil, detail("api.invalid_input", "reason", "TLS pinning requires *http.Transport")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, failure("api.client_closed", nil)
	}
	pinned := c.transports[pin]
	if pinned == nil {
		var err error
		pinned, err = NewPinnedTransport(base, pin)
		if err != nil {
			return nil, err
		}
		// Bound idle pools across Gateway key rotations.
		if len(c.transports) >= 16 {
			for key, old := range c.transports {
				old.CloseIdleConnections()
				delete(c.transports, key)
				break
			}
		}
		c.transports[pin] = pinned
	}
	api := *c.api
	client := *api.http
	client.Transport = pinned
	api.http = &client
	return &api, nil
}

func headerNames(h http.Header) []string {
	out := make([]string, 0, len(h))
	for k := range h {
		out = append(out, k)
	}
	return out
}
