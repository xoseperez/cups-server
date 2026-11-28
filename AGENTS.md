# AGENTS.md

<!-- sdd:base=.sdd -->

Guidance for coding agents working in this repository. [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md) stay the reference for users and contributors; this file is the short version, plus the rules the code follows that aren't written down there. Deeper references live under `.sdd/` (see [Where to find what](#where-to-find-what)).

## What this is

`cups-server` is a CUPS server for testing how LoRa Basics Station packet forwarders implement CUPS. Upstream Basic Station, vendor builds and forks, and ports to other platforms are all clients it should serve and exercise. It sends the CUPS URI, the network-server URI, both credential sets and signed firmware, each only when it differs from what the gateway reports. It can also misbehave on purpose (the `[test]` faults) to show how a client copes.

Keep that purpose in mind:

- **Upstream is the reference.** The wire format follows upstream Basic Station: `src/cups.c` for the protocol, `pysys/tcutils.py` for credential normalisation. When behaviour is unclear, check upstream's source, not another implementation.
- **Stay implementation-neutral.** Examples, tests and docs don't belong to any one downstream user. For `model`, use the platform names Basic Station itself reports (`linux`, `corecell`, …), not product or board names.
- **Deliberate misbehaviour is opt-in.** Anything that makes the server act unlike a plain CUPS server must be switched on in configuration, warned about in the log while it is on, and documented in the README.

## Layout

```text
src/
  main.rs        command line, logging, SIGHUP reload, shutdown
  protocol.rs    the wire format: request JSON, EUI forms, URI checks, segment encoding
  cred.rs        credential sets: PEM/DER normalisation, the blob and its CRC
  config.rs      the configuration set (server.toml, gateways/, releases/), errors with file and line
  answer.rs      what to send: the per-segment comparison and the release rules
  auth.rs        certificate and token digests, compared in constant time
  faults.rs      the [test] section
  server.rs      handle() decides an answer from plain inputs; serve() is the TLS listener around it
  tls.rs         the rustls acceptor, with an optional client CA
tests/
  common/        shared helpers: TempDir, fixtures, Report (a request as a station writes it), decode()
  config.rs      the example set, and each kind of configuration error
  rules.rs       answers through handle(): no rewrite, authentication, release rules, faults
  tls.rs         the real listener over TLS
  golden.rs      credential blobs compared byte for byte with upstream's test server
  golden/        inputs, expected outputs, and generate.py that makes them
  station/run.sh end to end, with a real Basic Station build as the client
examples/        a complete, commented configuration set (the secrets it names are not shipped)
```

## Commands

- **Quick loop:** `cargo test`.
- **Before calling a change done:** `./ci.sh`. It runs everything CI runs: formatting, clippy with warnings as errors, the tests, `cargo deny check` and static builds for both musl targets. It needs cargo-deny, cargo-zigbuild and zig. Without them, run at least:

  ```sh
  cargo fmt --check
  cargo clippy --locked --all-targets -- -D warnings
  cargo test --locked
  ```

- **Station test:** `tests/station/run.sh` builds Basic Station and runs it against the server. Its header lists its settings and limits. It is slow and needs network access the first time. Run it when a change affects what goes on the wire: `protocol.rs`, `cred.rs`, `answer.rs`, `server.rs`, `faults.rs` or `tls.rs`.
- **Golden files:** `tests/golden/generate.py <basicstation checkout>` regenerates `tests/golden/expected/`. Use it only to add a case or when upstream's normalisation changes, and never edit the expected files by hand.
- **Release archives:** `./ci.sh release` writes them to `dist/`.

The toolchain is pinned in `rust-toolchain.toml`, and the minimum Rust version is `rust-version` in `Cargo.toml`. Every build uses `--locked`, so `Cargo.lock` stays committed.

## Checking an implementation by hand

1. Write `gateways/<eui>.toml` for the device under test, with the digest of its certificate or token in `[auth]`.
2. Run `cups-server -c server.toml` with `log_level = "debug"`.
3. Read the log. The first check-in says `sent <segments>`. When the next check-in says `sent nothing`, the client stored exactly what it was sent and reports the matching CRCs and URIs. A segment sent again on every check-in means the client didn't store it, or computes its CRC differently. A `held:` note says why a release was not offered.
4. To try a fault, add or change `[test]` in `server.toml` and send `SIGHUP`. No restart is needed.

## Rules the code follows

### Wire format and credentials

- **Credential sets are byte-exact.** The server decides whether to resend a set by comparing its CRC with the one the gateway reports, so every byte must match what the station stores. A change to normalisation in `cred.rs` must keep `tests/golden.rs` passing. If upstream's output changes, regenerate the golden files and say why.
- **Every answer has all six segments, in order,** with an exact `Content-Length`. The station reads no other kind of body, so don't switch to chunked encoding.
- **Station limits are refused at load.** Configuration loading refuses what upstream's station would misread:
  - a PKCS#8 P-256 key, or any DER length in the one-byte long form;
  - a URI with a path, or without a port;
  - a token that starts with `0`.

  The README lists these. Keep the error messages telling the user how to fix the file.

### Configuration

- **Unknown keys are errors.** Every configuration struct uses `#[serde(deny_unknown_fields)]`. A new key gets the same, plus a line in the README's tables, plus a commented entry in `examples/` where it helps.
- **Every error is reported, with its file and line where possible,** rather than stopping at the first.
- **A set with any error is never applied,** at start or at reload.
- **`tests/config.rs` parses `examples/`,** so changing an example means updating its assertions.

### Security

- **Never log a secret:** a token, a key, or anything a caller presented. Log digests, CRCs, sizes and names instead.
- **Gateway files hold SHA-256 digests, not secrets.** Compare digests in constant time, as `auth.rs` does.
- **Faults act only on authenticated gateways,** and every request logs a warning while one is on. A new fault follows both rules and appears in `Faults::describe()`.
- **The server never signs anything,** and holds no private signing key.

### Dependencies

- **Licences:** `deny.toml` allows MIT, Apache-2.0, BSD-2-Clause and BSD-3-Clause. A dependency under any other licence needs a named exception with its reason. Ask before adding one.
- **Prefer what is already there:** the standard library, or a small function, over a new crate. `cred.rs` reads PEM and base64 itself, which keeps its normalisation exactly in step with upstream's.

### Style

- **SPDX header:** every Rust, shell and Python file starts with one. Copy it from an existing file.
- **Comments explain why** in plain sentences: the station behaviour, the measurement or the hazard behind the code. Don't refer to tickets, requirement IDs, plan or review documents, or phases; they mean nothing to someone reading the file later.
- **Prose:** British spelling (licence, normalise, colour), short sentences, no marketing.
- **Error messages:** say what is wrong and, where possible, how to fix it.
- **Tests:** a test that goes through the public API lives in `tests/`. Unit tests of private helpers stay in the module's `#[cfg(test)]` block.

### Documentation

- **README.md** is the user reference: the configuration tables, the faults, compatibility.
- **CONTRIBUTING.md** covers tools, checks and releases.
- **CHANGELOG.md:** add a line under `Unreleased` for every change a user would notice.

## Where to find what

- **System topology** → `.sdd/architecture.md`
- **Coding standards** → `.sdd/conventions.md`
- **Non-negotiables** → `.sdd/constitution.md`. Bending any of these needs an explicit decision in a feature's `review-response.md`.
- **Per-feature work** → `.sdd/specs/NNN-…/`

## Workflow for a new feature

1. `/sdd:specify <slug>` → creates `.sdd/specs/NNN-<slug>/spec.md`, fills it interactively.
2. `/sdd:plan NNN-<slug>` → drafts `plan.md` after reading the spec and grounding in code.
3. `/sdd:check NNN-<slug>` → runs a soft readiness audit of requirement coverage and verification evidence before requesting review.
4. `/sdd:review-request NNN-<slug>` → drafts `review-request.md`: a prompt for an **independent third-party agent** to read the spec/plan/constitution and produce `review-response.md`. **Human gate before code is written.**
5. Back in the original session, process `review-response.md`: update `spec.md` / `plan.md` / `tasks.md` as needed, then implement.
