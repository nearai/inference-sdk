package nearai

import (
	"net/http"
	"time"
)

const (
	materialTimeout = 30 * time.Second
	materialRetries = 2
)

func noMaterialRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// fetchVerificationMaterial retries one bounded download. Callers own the
// deadline, content validation and publication to any verified cache.
func fetchVerificationMaterial(client *http.Client, req *http.Request, limit int64) (*http.Response, []byte, error) {
	return retryPolicy{verification: true}.buffered(client, req, materialRetries, limit)
}
