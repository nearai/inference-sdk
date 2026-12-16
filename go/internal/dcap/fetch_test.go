package dcap

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCollateralRetriesOnlyFailedLookup(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte("collateral"))
	}))
	defer server.Close()
	client := &http.Client{Transport: contextTransport{t.Context()}}
	body, err := httpGet(client, server.URL)
	if err != nil || string(body) != "collateral" || calls != 2 {
		t.Fatalf("got %d calls, %q, %v", calls, body, err)
	}
}
