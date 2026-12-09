package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	"github.com/google/go-tdx-guest/proto/tdx"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		model = "z-ai/glm-5.3-flash"
	}
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	api, err := nearai.NewAttestationClient(nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL"), HTTPClient: client})
	if err != nil {
		return err
	}
	fetched, err := api.FetchModelAttestations(ctx, model, nearai.FetchOptions{SigningAlgo: nearai.Ed25519})
	if err != nil {
		return err
	}
	if len(fetched.Attestations) == 0 {
		return fmt.Errorf("no attestation returned for %s", model)
	}
	for _, report := range fetched.Attestations {
		cpu, err := intelMaterials(ctx, client, report.IntelQuote)
		if err != nil {
			return err
		}
		materials := nearai.ModelVerificationMaterials{CPU: cpu}
		if report.NvidiaPayload != nil {
			materials.GPU, err = nvidiaMaterials(ctx, client, *report.NvidiaPayload)
			if err != nil {
				return err
			}
		}
		if manager := report.ComposeManagerAttestation; manager != nil {
			materials.ComposeManager, err = intelMaterials(ctx, client, manager.IntelQuote)
			if err != nil {
				return err
			}
		}
		verified, err := nearai.VerifyModelAttestationLocal(ctx, report, fetched.ClientBinding, materials, nearai.AttestationPolicy{})
		if err != nil {
			return err
		}
		fmt.Printf("%s: TCB %s, GPU %s, Compose Manager verified: %t\n", model, verified.TCBStatus, verified.GPUEvidence, verified.Deployment.ComposeManager != nil)
	}
	return nil
}

// Select PCS collateral from the PCK certificate chain embedded in GLM's TDX v4 quote.
func intelMaterials(ctx context.Context, client *http.Client, encoded string) (*nearai.IntelVerificationMaterials, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(encoded, "0x"))
	if err != nil {
		return nil, err
	}
	parsed, err := abi.QuoteToProto(raw)
	if err != nil {
		return nil, err
	}
	quote, ok := parsed.(*tdx.QuoteV4)
	if !ok {
		return nil, errors.New("expected a TDX v4 quote")
	}
	chain := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData().GetPckCertChain()
	block, _ := pem.Decode(chain)
	if block == nil {
		return nil, errors.New("missing embedded PCK certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	extension, err := pcs.PckCertificateExtensions(cert)
	if err != nil {
		return nil, err
	}
	var ca string
	switch cert.Issuer.CommonName {
	case "Intel SGX PCK Platform CA":
		ca = "platform"
	case "Intel SGX PCK Processor CA":
		ca = "processor"
	default:
		return nil, fmt.Errorf("unrecognized PCK issuer %q", cert.Issuer.CommonName)
	}
	get := func(url string) (nearai.IntelPCSResponse, error) {
		body, headers, err := request(ctx, client, http.MethodGet, url, nil)
		return nearai.IntelPCSResponse{Body: body, Headers: headers}, err
	}
	var collateral nearai.IntelTDXCollateral
	if collateral.PCKCRL, err = get(pcs.PckCrlURL(ca)); err != nil {
		return nil, err
	}
	if collateral.TCBInfo, err = get(pcs.TcbInfoURL(extension.FMSPC)); err != nil {
		return nil, err
	}
	if collateral.QEIdentity, err = get(pcs.QeIdentityURL() + "?update=standard"); err != nil {
		return nil, err
	}
	root, err := get("https://certificates.trustedservices.intel.com/IntelSGXRootCA.der")
	if err != nil {
		return nil, err
	}
	collateral.RootCACRL = root.Body
	return &nearai.IntelVerificationMaterials{Collateral: collateral}, nil
}

func nvidiaMaterials(ctx context.Context, client *http.Client, payload string) (*nearai.NvidiaVerificationMaterials, error) {
	const base = "https://nras.attestation.nvidia.com"
	verdict, _, err := request(ctx, client, http.MethodPost, base+"/v3/attest/gpu", strings.NewReader(payload))
	if err != nil {
		return nil, err
	}
	var envelope []json.RawMessage
	var entry []json.RawMessage
	var kind, token string
	if json.Unmarshal(verdict, &envelope) != nil || len(envelope) == 0 || json.Unmarshal(envelope[0], &entry) != nil || len(entry) < 2 ||
		json.Unmarshal(entry[0], &kind) != nil || kind != "JWT" || json.Unmarshal(entry[1], &token) != nil || token == "" {
		return nil, errors.New("missing NRAS overall JWT")
	}
	keys, _, err := request(ctx, client, http.MethodGet, base+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	return &nearai.NvidiaVerificationMaterials{AttestationJWT: token, TrustedJWKS: keys}, nil
}

func request(ctx context.Context, client *http.Client, method, url string, body io.Reader) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return nil, nil, fmt.Errorf("%s %s: %s", method, req.URL.Path, response.Status)
	}
	data, err := io.ReadAll(response.Body)
	return data, response.Header, err
}
