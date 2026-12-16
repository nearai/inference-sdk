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
			"request_nonce":         r.URL.Query().Get("nonce"),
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

func TestPQGatewayReceipt(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/pq-gateway.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm       string
		Report, Receipt json.RawMessage
		TLS             string
		Data            string `json:"report_data"`
	}
	if err = json.Unmarshal(data, &cases); err != nil || len(cases) != 2 {
		t.Fatal("invalid fixtures")
	}
	for _, c := range cases {
		var tls []byte
		if c.TLS != "" {
			tls = bytes.Repeat([]byte{3}, 32)
		}
		nonce := bytes.Repeat([]byte{7}, 32)
		digest, err := hex.DecodeString(c.Data)
		if err != nil {
			t.Fatal(err)
		}
		key, err := VerifyPQGatewayBinding(c.Algorithm, c.Report, nonce, tls, digest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyPQGatewayBinding(c.Algorithm, c.Report, nonce, tls, make([]byte, 64)); err == nil {
			t.Fatal("accepted wrong binding")
		}

		req, res := []byte{1}, []byte{2}
		if err = key.VerifyReceipt("id", req, res, c.Receipt); err != nil {
			t.Fatal(err)
		}
		wrongKind := bytes.Replace(c.Receipt, []byte("\"gateway\""), []byte("\"provider_tee\""), 1)
		if key.VerifyReceipt("id", res, req, c.Receipt) == nil || key.VerifyReceipt("id", req, res, wrongKind) == nil {
			t.Fatal("accepted a mismatched gateway receipt")
		}
	}
}

func TestPQReceiptUnavailable(t *testing.T) {
	for _, tc := range []struct {
		input    string
		expected bool
	}{
		{`{"error_code":"unavailable","message":"pending"}`, true},
		{`{"error_code":"unavailable","message":"pending","text":"invalid"}`, false},
		{`{"status":"unavailable","signature":"invalid"}`, false},
	} {
		if unavailableReceipt([]byte(tc.input)) != tc.expected {
			t.Fatal(tc.input)
		}
	}
}

func TestPQInterop(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/pq-interop.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm string
		PublicKey string `json:"signing_key"`
		Receipt   json.RawMessage
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, v := range cases {
		var receipt struct {
			Address string `json:"signing_address"`
			Text    string
		}
		if err = json.Unmarshal(v.Receipt, &receipt); err != nil {
			t.Fatal(err)
		}
		record := PQRecord{ID: "r.1", Algorithm: v.Algorithm, Address: receipt.Address, Text: receipt.Text, PublicKey: v.PublicKey}
		if err = record.Verify(v.Receipt); err != nil {
			t.Fatal(err)
		}

		var fields []any
		if err = json.Unmarshal([]byte(receipt.Text), &fields); err != nil {
			t.Fatal(err)
		}
		encoded, err := pqJSON(fields)
		if err != nil || string(encoded) != receipt.Text {
			t.Fatal("noncanonical UTF-8 transcript")
		}
		record.Text += " "
		if record.Verify(v.Receipt) == nil {
			t.Fatal("accepted modified receipt")
		}
	}
}
