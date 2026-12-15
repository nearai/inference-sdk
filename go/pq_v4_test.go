package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestPQModelBinding(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/pq-v4.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm, Model, Pin string
		SigningSize           int    `json:"signing_size"`
		ReportData            string `json:"report_data"`
		TLS                   bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		report, err := hex.DecodeString(c.ReportData)
		if err != nil {
			t.Fatal(err)
		}
		enc := bytes.Repeat([]byte{0x11}, 1216)
		sig := bytes.Repeat([]byte{0x22}, c.SigningSize)
		nonce := bytes.Repeat([]byte{0x33}, 32)
		var tls []byte
		if c.TLS {
			tls = bytes.Repeat([]byte{0x44}, 32)
		}

		verify := func() (string, error) {
			return VerifyPQModelBinding(c.Algorithm, c.Model, enc, sig, nonce, tls, report)
		}
		if pin, err := verify(); err != nil || pin != c.Pin {
			t.Fatalf("pin %s: %v", pin, err)
		}
		for _, field := range [][]byte{enc, sig, nonce, report} {
			field[0] ^= 1
			if _, err := verify(); err == nil {
				t.Fatal("accepted modified binding")
			}
			field[0] ^= 1
		}
		sig = sig[1:]
		if _, err := verify(); err == nil {
			t.Fatal("accepted truncated signing key")
		}
	}
}

func TestPQClientStopsAtUnboundQuote(t *testing.T) {
	signing := make([]byte, 2592)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/attestation/report" {
			t.Error("unexpected inference request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("include_tls_fingerprint") != "true" {
			t.Error("expected TLS binding to be requested")
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"model_name":            r.URL.Query().Get("model"),
			"signing_algo":          "ml-dsa-87",
			"key_mode":              "ephemeral",
			"signing_address":       pqDigest(signing),
			"signing_public_key":    hex.EncodeToString(signing),
			"encryption_public_key": hex.EncodeToString(make([]byte, 1216)),
		})
	}))
	defer server.Close()
	verified := false
	client := PQClient{
		TLSFingerprint: make([]byte, 32),
		HTTP:           server.Client(),
		BaseURL:        server.URL,
		Algorithm:      "ml-dsa-87",
		VerifyQuote: func(context.Context, json.RawMessage) ([]byte, error) {
			verified = true
			return make([]byte, 64), nil
		},
	}

	raw, _ := json.Marshal(map[string]string{"model": t.Name()})
	result, err := client.Request(t.Context(), "/v1/embeddings", raw)

	if !verified || err == nil || result != nil {
		t.Fatal("expected report data rejection before inference")
	}
}
