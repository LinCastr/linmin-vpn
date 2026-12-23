#!/usr/bin/env bash
# Builds the three programs the way releases are built: the same source and the
# same toolchain give the same bytes, whatever the directory, user or time.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

export LC_ALL=C TZ=UTC CARGO_INCREMENTAL=0
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$cargo_home=/cargo ${RUSTFLAGS:-}"

cargo build --release --locked --workspace --bins "$@"
