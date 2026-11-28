#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Xose Pérez
# SPDX-License-Identifier: BSD-3-Clause
#
# Every check and build of the CUPS server, as CI runs it, so a local run
# catches what CI would.
#
# usage: ci.sh            format, lints, tests, dependency policy, and the
#                         static Linux builds for x86-64 and arm64
#        ci.sh release    the same, then one archive per target in dist/
#
# Needs: the toolchain in rust-toolchain.toml, cargo-deny, cargo-zigbuild
# with zig (for the arm64 C code in the TLS stack), and cargo-about for
# `release`.

set -euo pipefail
cd "$(dirname "$0")"

TARGETS=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl)

step() { printf '\n== %s\n' "$*"; }

step "format"
cargo fmt --check
step "lints"
cargo clippy --locked --all-targets -- -D warnings
step "tests"
cargo test --locked
step "dependency policy (licences, advisories, sources)"
cargo deny check
for t in "${TARGETS[@]}"; do
    step "static build for $t"
    cargo zigbuild --locked --release --target "$t"
done

if [ "${1:-}" = release ]; then
    version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
    step "release archives for $version"
    cargo about generate --locked --fail about.hbs -o target/THIRD-PARTY-LICENSES
    rm -rf target/dist dist
    mkdir -p target/dist dist
    for t in "${TARGETS[@]}"; do
        name=cups-server-$version-$t
        mkdir -p "target/dist/$name"
        cp "target/$t/release/cups-server" LICENSE README.md target/THIRD-PARTY-LICENSES "target/dist/$name/"
        cp -r examples "target/dist/$name/"
        find "target/dist/$name/examples" -name '.*' -prune -exec rm -rf {} +
        tar -C target/dist -czf "dist/$name.tar.gz" "$name"
        echo "dist/$name.tar.gz"
    done
fi
