package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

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
		params, err := nearai.ParseModelCollateralParams(ctx, report)
		if err != nil {
			return err
		}
		var cpu nearai.CPUCollateral
		switch lookup := params.CPU.(type) {
		case nearai.IntelCollateralParams:
			cpu, err = intelCollateral(ctx, client, lookup)
		case nearai.AMDSNPCollateralParams:
			cpu, err = amdCollateral(ctx, client, lookup)
		default:
			return errors.New("unsupported CPU")
		}
		if err != nil {
			return err
		}
		collateral := nearai.ModelCollateral{CPU: cpu}
		if report.NvidiaPayload != nil {
			collateral.GPU, err = nvidiaCollateral(ctx, client, *report.NvidiaPayload)
			if err != nil {
				return err
			}
		}
		if manager := params.ComposeManager; manager != nil {
			collateral.ComposeManager, err = intelCollateral(ctx, client, *manager)
			if err != nil {
				return err
			}
		}
		verified, err := nearai.VerifyModelAttestation(ctx, report, fetched.ClientBinding, nearai.VerificationOptions{Collateral: &collateral})
		if err != nil {
			return err
		}
		fmt.Printf("%s: TCB %s, GPU %s, Compose Manager verified: %t\n", model, verified.TCBStatus, verified.GPUEvidence, verified.Deployment.ComposeManager != nil)
	}
	return nil
}

func amdCollateral(ctx context.Context, client *http.Client, params nearai.AMDSNPCollateralParams) (*nearai.AMDSNPCollateral, error) {
	var data nearai.AMDSNPCollateral
	for _, item := range []struct {
		path string
		dst  *[]byte
	}{
		{params.CRLPath, &data.CRL}, {params.VCEKPath, &data.VCEK}, {params.ChainPath, &data.Chain},
	} {
		if item.path == "" {
			continue
		}
		raw, _, err := request(ctx, client, http.MethodGet, "https://kdsintf.amd.com"+item.path, nil)
		if err != nil {
			return nil, err
		}
		*item.dst = raw
	}
	return &data, nil
}

func intelCollateral(ctx context.Context, client *http.Client, params nearai.IntelCollateralParams) (*nearai.IntelTDXCollateral, error) {
	var err error
	const base = "https://api.trustedservices.intel.com"
	get := func(url string) (nearai.IntelPCSResponse, error) {
		body, headers, err := request(ctx, client, http.MethodGet, url, nil)
		return nearai.IntelPCSResponse{Body: body, Headers: headers}, err
	}
	var collateral nearai.IntelTDXCollateral
	if collateral.PCKCRL, err = get(base + "/sgx/certification/v4/pckcrl?ca=" + params.CA + "&encoding=der"); err != nil {
		return nil, err
	}
	if collateral.TCBInfo, err = get(base + "/tdx/certification/v4/tcb?fmspc=" + params.FMSPC); err != nil {
		return nil, err
	}
	if collateral.QEIdentity, err = get(base + "/tdx/certification/v4/qe/identity?update=standard"); err != nil {
		return nil, err
	}
	root, err := get("https://certificates.trustedservices.intel.com/IntelSGXRootCA.der")
	if err != nil {
		return nil, err
	}
	collateral.RootCACRL = root.Body
	return &collateral, nil
}

func nvidiaCollateral(ctx context.Context, client *http.Client, payload string) (*nearai.NvidiaCollateral, error) {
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
	return &nearai.NvidiaCollateral{RequestPayload: payload, AttestationJWT: token, TrustedJWKS: keys}, nil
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
