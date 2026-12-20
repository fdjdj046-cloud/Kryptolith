#!/usr/bin/env bash
# Reproducibility-oriented Linux build recipe. Does not sign or install.
# Use the same compiler, platform, linker, dependency bytes and source date.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
: "${SOURCE_DATE_EPOCH:?Set the fixed source revision timestamp (UTC seconds)}"
: "${CARGO_TARGET_DIR:?Set an explicit private build output path}"
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]
mkdir -p -- "$CARGO_TARGET_DIR"
target="$(cd -- "$CARGO_TARGET_DIR" && pwd -P)"
export CARGO_TARGET_DIR="$target" CARGO_INCREMENTAL=0 LC_ALL=C TZ=UTC
# Keep build workspace, target, and Cargo paths out of embedded Rust paths.
# Use a unit separator so paths containing spaces remain single rustc arguments.
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
cargo_home="$(cd -- "$cargo_home" && pwd -P)"
unset RUSTFLAGS
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$root=/kryptolith-src"$'\x1f'"--remap-path-prefix=$target=/kryptolith-target"$'\x1f'"--remap-path-prefix=$cargo_home=/cargo-home"
cd "$root"
rustc --version --verbose
cargo --version
cargo build --locked --release --workspace "$@"
