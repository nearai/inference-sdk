package main

import (
	"bytes"
	"encoding/gob"
	"net/http"
	"reflect"
	"testing"

	nearai "github.com/nearai/inference-sdk/go"
)

func TestArchiveRoundTrip(t *testing.T) {
	registerArchiveTypes()
	intel := &nearai.IntelTDXCollateral{PCKCRL: nearai.IntelPCSResponse{
		Body: []byte{0, 1, 255}, Headers: http.Header{"Sgx-Pck-Crl-Issuer-Chain": {"test-chain"}},
	}}
	manager := &nearai.ComposeManagerAttestation{
		Actions: []nearai.ComposeManagerAction{{"action": "compose_up", "services": []string{"server"}}},
	}
	original := archive{
		GatewayCollateral: nearai.GatewayCollateral{CPU: intel},
		Models: []modelEvidence{{
			Report: nearai.Attestation{ComposeManagerAttestation: manager},
			Collateral: nearai.ModelCollateral{
				CPU: &nearai.AMDSNPCollateral{CRL: []byte{1, 2, 3}}, ComposeManager: intel,
				GPU: &nearai.NvidiaCollateral{RequestPayload: "payload", AttestationJWT: "token", TrustedJWKS: []byte(`{"keys":[]}`)},
			},
		}},
		Golden: nearai.GoldenMeasurementsMaterials{
			CatalogJSON: []byte("{ }\n"), SignatureBundle: []byte("bundle"), ComposeFiles: [][]byte{[]byte("services: {}\r\n")},
		},
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(original); err != nil {
		t.Fatal(err)
	}
	var got archive
	if err := gob.NewDecoder(&buf).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, original) {
		t.Fatalf("archive changed after encoding: %+v", got)
	}
}
