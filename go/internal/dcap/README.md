# Embedded DCAP verifier

Go executes the embedded DCAP QVL WebAssembly module locally with
[wazero](https://github.com/wazero/wazero). The Go module includes the
artifact, so consumers can build with `CGO_ENABLED=0` without installing Rust
or a native DCAP library.

The Go bindings, collateral helpers and data types come from
[Phala Network's DCAP QVL Go bindings](https://github.com/Phala-Network/dcap-qvl/tree/364f78c2715167680be7e4a9ec6a482b8577027f/golang-bindings)
under the [MIT license](./LICENSE).
The [WASM wrapper](../../../tools/dcap-wasm/) uses
[DCAP QVL 0.7.1](https://github.com/Phala-Network/dcap-qvl/tree/05c200b752ecb824b73e5b1ae63cc047f1702ab2)
with RustCrypto and the Intel production root. Go fetches collateral with
context cancellation, bounded responses, redirect rejection and restricted
Intel CRL URLs.

Each call gets isolated guest memory without filesystem or network access.
Only compiled code is cached. The guest memory limit is 128 MiB and inputs
are limited to 16 MiB. Calls time out after two minutes and honor cancellation.

## Maintainer rebuild

To reproduce the committed artifact, run these commands from the repository
root on macOS arm64 with Rust 1.99.0.

```sh
rustup toolchain install 1.99.0 --profile minimal --component rustfmt --target wasm32-wasip1
RUSTUP_TOOLCHAIN=1.99.0 ./tools/dcap-wasm/build.sh
cargo fmt --manifest-path tools/dcap-wasm/Cargo.toml --check
CGO_ENABLED=0 go -C go test ./...
```

CI compares the rebuilt artifact byte for byte on macOS arm64. Linux
and macOS consumer tests use the same committed artifact. When upgrading,
check signed and tampered quotes, expired collateral, cancellation and
live E2E verification.

## Local comparison

Run the offline benchmark from the repository root.

```sh
go -C go test ./internal/dcap -run '^$' -bench BenchmarkOfflineTDXVerification
```

For a native comparison, [build the static library](../../scripts/build-dcap.sh)
and pass its directory to the linker.

```sh
lib_dir=$(go/scripts/build-dcap.sh)
CGO_ENABLED=1 CGO_LDFLAGS="-L$lib_dir" go -C go test -tags=dcap_native \
  ./internal/dcap -run '^$' -bench BenchmarkOfflineTDXVerification
```

The native binding keeps the synchronous `cgo.Handle` callback fix required
by the race detector and checkptr.
