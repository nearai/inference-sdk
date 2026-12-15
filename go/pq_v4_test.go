package nearai

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
