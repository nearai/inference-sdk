package wasm

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"sync"

	"github.com/tetratelabs/wazero"
)

//go:embed snp-tdx-verifier.wasm
var snpTDXWASM []byte
var snpTDXRuntime = wazero.NewRuntimeWithConfig(context.Background(), wazero.NewRuntimeConfig().WithCloseOnContextDone(true))
var snpTDXCompiled = sync.OnceValues(func() (wazero.CompiledModule, error) {
	return snpTDXRuntime.CompileModule(context.Background(), snpTDXWASM)
})

type CheckFailure struct{ Code, Reason string }

func (e *CheckFailure) Error() string { return e.Code + ": " + e.Reason }

func RunSNPTDX(ctx context.Context, request, result any) error {
	input, err := json.Marshal(request)
	if err != nil {
		return err
	}
	code, err := snpTDXCompiled()
	if err != nil {
		return err
	}
	module, err := snpTDXRuntime.InstantiateModule(ctx, code, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return err
	}
	defer module.Close(ctx)
	mem := module.Memory()
	allocated, err := module.ExportedFunction("alloc").Call(ctx, uint64(len(input)))
	if err != nil {
		return err
	}
	if !mem.Write(uint32(allocated[0]), input) {
		return errors.New("invalid evidence input length")
	}
	output, err := module.ExportedFunction("run").Call(ctx, allocated[0], uint64(len(input)))
	if err != nil {
		return err
	}
	data, ok := mem.Read(uint32(output[0]>>32), uint32(output[0]))
	if !ok {
		return errors.New("invalid evidence result")
	}
	var reply struct {
		Result json.RawMessage
		Check  *CheckFailure
		Error  string
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		return err
	}
	if reply.Check != nil {
		return reply.Check
	}
	if reply.Error != "" {
		return errors.New(reply.Error)
	}
	return json.Unmarshal(reply.Result, result)
}
