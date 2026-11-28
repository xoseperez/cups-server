# Contributing

How to build, check and release the CUPS server. What it does and how to configure it is in the [README](README.md).

## Tools

- **Rust:** the toolchain pinned in `rust-toolchain.toml`, with `rustfmt`, `clippy` and both musl targets. `rustup toolchain install`, run in this folder, installs all of it.
- **For `ci.sh`:**
  - [cargo-deny](https://github.com/EmbarkStudios/cargo-deny), for the dependency policy;
  - [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) and [zig](https://ziglang.org/) 0.14, for the static builds. The TLS stack has C code, and zig cross-compiles it for arm64;
  - [cargo-about](https://github.com/EmbarkStudios/cargo-about), for `ci.sh release` only.

  ```sh
  cargo install --locked cargo-deny cargo-zigbuild cargo-about
  ```

- **For `tests/station/run.sh`:** git, make, a C compiler, openssl and python3.

## Checks

`ci.sh` runs every check CI runs, in this order:

1. `cargo fmt --check`
2. `cargo clippy --locked --all-targets -- -D warnings`
3. `cargo test --locked`
4. `cargo deny check`: licences, advisories, bans and sources
5. a static release build for each target

Run it before sending a change. For a quicker loop while working, `cargo test` alone is enough.

CI (`.github/workflows/ci.yml`) has three jobs:

- **`build`:** `ci.sh release`, then it uploads the archives;
- **`arm64`:** starts the arm64 binary on an arm64 host and checks a configuration set;
- **`station`:** runs `tests/station/run.sh`.

## Tests

- **Unit and integration tests** (`cargo test`) cover:
  - request parsing, segment encoding and credential normalisation;
  - configuration errors, authentication and the release rules;
  - the bench faults, and the listener over real TLS.

  The helpers shared between test files are in `tests/common/`.
- **Golden tests** (`tests/golden.rs`) check that the server builds the same credential sets and CRCs as Basic Station's own test server, byte for byte. The expected files are committed. Regenerate them only when you add a case or Basic Station's normalisation changes:

  ```sh
  tests/golden/generate.py <path to a basicstation checkout>
  ```

  The keys in `tests/golden/inputs/` were made for these tests and secure nothing.
- **Station test** (`tests/station/run.sh`) builds Basic Station's Linux station with its simulated radio and runs it as the client. It runs three scenarios:
  - **A:** URIs and both credential sets, then a second check-in that must get nothing;
  - **B:** token authentication and a signed image that Basic Station verifies and runs;
  - **C:** the same image with its signature corrupted, which Basic Station must refuse.

  It has these settings:

  | Variable | Default | Meaning |
  | --- | --- | --- |
  | `BASICSTATION_REPO` | `https://github.com/xoseperez/basicstation.git` | Git URL or local clone to build the station from |
  | `BASICSTATION_COMMIT` | `30504cd` | Commit to build |
  | `WORK` | `target/station-test` | Scratch folder; the station build is kept there per commit |
  | `PORT` | `16041` | Port the server listens on |

  The first run needs network access: the station's build clones mbedTLS and lora_gateway. The station writes its update to `/tmp/update.bin`, so two runs must not overlap.

## Dependencies

`deny.toml` allows MIT, Apache-2.0, BSD-2-Clause and BSD-3-Clause, and names four exceptions for the TLS stack. A new dependency under any other licence fails `cargo deny check` until someone decides about it and adds a named exception with the reason. Keep `Cargo.lock` committed: every build and check uses `--locked`.

## Releases

1. Set the new version in `Cargo.toml`, and move the `Unreleased` entries in `CHANGELOG.md` under it.
2. Run `./ci.sh release`. It writes one archive per target to `dist/`. Each archive holds:
   - the binary;
   - `README.md`, `LICENSE` and `THIRD-PARTY-LICENSES` (made by `cargo about` from `Cargo.lock`);
   - the `examples/` set.
3. CI's `build` job makes the same archives and keeps them as a workflow artifact.
