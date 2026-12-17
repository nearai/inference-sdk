//go:build !dcap_native

package wasm

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed dcap.wasm
var dcapWASM []byte

// Cache compiled code, never guest memory or verification evidence. Every call
// receives an isolated instance with no filesystem or network access.
var dcapCache = wazero.NewCompilationCache()

func RunDCAP(ctx context.Context, request, result any) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}

	input, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if len(input) > 16<<20 {
		return fmt.Errorf("dcap: input exceeds verifier limit")
	}

	config := wazero.NewRuntimeConfig().WithCompilationCache(dcapCache).
		WithMemoryLimitPages(2048).WithCloseOnContextDone(true)
	runtime := wazero.NewRuntimeWithConfig(ctx, config)
	defer runtime.Close(context.Background())
	if _, err = wasi_snapshot_preview1.Instantiate(ctx, runtime); err != nil {
		return err
	}

	var output bytes.Buffer
	moduleConfig := wazero.NewModuleConfig().WithName("").
		WithStdin(bytes.NewReader(input)).WithStdout(&output)
	if _, err = runtime.InstantiateWithConfig(ctx, dcapWASM, moduleConfig); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("dcap: verifier execution failed: %w", err)
	}
	var response struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if err = json.Unmarshal(output.Bytes(), &response); err != nil {
		return fmt.Errorf("dcap: invalid verifier output: %w", err)
	}
	if response.Error != "" {
		return fmt.Errorf("dcap: %s", response.Error)
	}
	if len(response.Result) == 0 {
		return fmt.Errorf("dcap: missing verifier result")
	}
	return json.Unmarshal(response.Result, result)
}
