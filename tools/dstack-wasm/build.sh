#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_TARGET_DIR="$(pwd)/tools/dstack-wasm/target"
export RUSTFLAGS="--remap-path-prefix=$(pwd)=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo -Clink-arg=--max-memory=134217728"
export SOURCE_DATE_EPOCH=0
cargo +1.99.0 build --manifest-path tools/dstack-wasm/Cargo.toml --release --locked --target wasm32-unknown-unknown
for dest in js/src/wasm py/src/nearai_inference_sdk/wasm go/internal/dstack; do
  install -m 644 "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/nearai_model_evidence_wasm.wasm" "$dest/evidence.wasm"
done
