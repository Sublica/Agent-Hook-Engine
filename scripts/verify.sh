#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo clippy --locked --workspace --lib --bins --all-features -- -D warnings -D clippy::panic -D clippy::undocumented-unsafe-blocks
cargo test --locked --workspace
