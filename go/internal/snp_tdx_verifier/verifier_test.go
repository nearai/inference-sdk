package snptdxverifier

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestSNPWithEmbeddedCertificatesFetchesOnlyCRL(t *testing.T) {
	paths := CollateralPaths{CRLPath: "/crl"}
	collateral, err := GetCollateral(t.Context(), "https://example.org", paths, func(_ context.Context, url string) (string, error) {
		if url != "https://example.org/crl" {
			return "", fmt.Errorf("unexpected request %s", url)
		}
		return "abcd", nil
	})
	if err != nil || collateral != (Collateral[string]{CRL: "abcd"}) {
		t.Fatalf("got %+v, %v", collateral, err)
	}
}

func TestSNPWithDetachedCertificates(t *testing.T) {
	const fixtures = "../../../rs/src/dstack/fixtures/"
	readHex := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(data)
	}
	attestation := readHex(fixtures + "turin.scale")
	proof, err := Prepare(t.Context(), attestation)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := SNPCollateralPaths(t.Context(), proof.SNPReport)
	if err != nil {
		t.Fatal(err)
	}
	crl := readHex(fixtures + "turin.crl")
	vcek := readHex(fixtures + "turin-vcek.pem")
	chain := readHex("../../../rs/src/snp/turin-ask.der")
	const base = "https://example.org/vcek/v1/Turin/"
	collateral, err := GetCollateral(t.Context(), "https://example.org", paths, func(_ context.Context, url string) (string, error) {
		switch {
		case url == base+"crl":
			return crl, nil
		case url == base+"cert_chain":
			return chain, nil
		case strings.HasPrefix(url, base) && strings.Contains(url, "?fmcSPL="):
			return vcek, nil
		default:
			return "", fmt.Errorf("unexpected request %s", url)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	const now = 1797292800 // Within the signed fixture's validity window.
	claims, err := VerifySNPReport(t.Context(), proof.SNPReport, collateral, now)
	if err != nil {
		t.Fatal(err)
	}
	if claims["kind"] != "sev-snp" || len(claims["report_data"]) != 128 {
		t.Fatal("missing verified SNP claims")
	}
	collateral.CRL = "00"
	if _, err := VerifySNPReport(t.Context(), proof.SNPReport, collateral, now); err == nil {
		t.Fatal("invalid CRL accepted")
	}
}
