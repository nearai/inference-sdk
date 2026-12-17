//go:build !dcap_native

package dcap

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/nearai/inference-sdk/go/internal/wasm"
)

type wasmRequest struct {
	Operation  string             `json:"operation"`
	Input      string             `json:"input"`
	Collateral *QuoteCollateralV3 `json:"collateral,omitempty"`
	Now        uint64             `json:"now"`
	Root       string             `json:"root,omitempty"`
}

func ParseQuote(raw []byte) (*Quote, error) {
	return ParseQuoteContext(context.Background(), raw)
}

func ParseQuoteContext(ctx context.Context, raw []byte) (*Quote, error) {
	var result Quote
	err := wasm.RunDCAP(ctx, wasmRequest{Operation: "parse", Input: hex.EncodeToString(raw)}, &result)
	return &result, err
}

func Verify(raw []byte, collateral *QuoteCollateralV3, now uint64) (*VerifiedReport, error) {
	return VerifyContext(context.Background(), raw, collateral, now)
}

func VerifyContext(ctx context.Context, raw []byte, collateral *QuoteCollateralV3, now uint64) (*VerifiedReport, error) {
	var result VerifiedReport
	err := wasm.RunDCAP(ctx, wasmRequest{Operation: "verify", Input: hex.EncodeToString(raw), Collateral: collateral, Now: now}, &result)
	return &result, err
}

func VerifyWithRootCA(raw []byte, collateral *QuoteCollateralV3, root []byte, now uint64) (*VerifiedReport, error) {
	if len(root) == 0 {
		return nil, fmt.Errorf("dcap: empty root CA input")
	}
	var result VerifiedReport
	err := wasm.RunDCAP(context.Background(), wasmRequest{
		Operation:  "verify",
		Input:      hex.EncodeToString(raw),
		Collateral: collateral,
		Now:        now,
		Root:       hex.EncodeToString(root),
	}, &result)
	return &result, err
}

func ParsePCKExtensionFromPEM(raw []byte) (*PCKExtension, error) {
	var result PCKExtension
	err := wasm.RunDCAP(context.Background(), wasmRequest{Operation: "pck", Input: hex.EncodeToString(raw)}, &result)
	return &result, err
}
