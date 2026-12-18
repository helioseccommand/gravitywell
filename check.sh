#!/usr/bin/env bash
set -euo pipefail
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
if command -v cargo-deny >/dev/null 2>&1; then
    cargo deny check
fi
echo "gravitywell: checks OK"
