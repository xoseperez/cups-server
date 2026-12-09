# cups-server

A CUPS server for testing how [LoRa Basics Station](https://doc.sm.tc/station/) packet forwarders implement CUPS. CUPS is Basic Station's configuration and update protocol: a gateway checks in at start and then once a day, and the server answers with whatever differs from what that gateway should have. That can be the CUPS URI, the network-server URI, either credential set, or a signed firmware image.

Upstream Basic Station is one CUPS client among several: gateway vendors ship their own builds and forks, and other projects port it to new platforms. This server is the same well-defined counterpart for all of them, so you can check what an implementation stores, what it reports on its next check-in, and how it copes when the server misbehaves.

This server:

- authenticates each gateway by its client certificate or by a token;
- sends only what differs, so a gateway that is up to date gets an empty answer and nothing is written twice to its flash;
- offers a release only to gateways of the right model and version, and only with a signature made by a key the gateway holds;
- never holds a private signing key: releases carry signatures made beforehand;
- injects faults on request: HTTP errors, dropped connections, truncated answers and corrupted signatures (see [Bench fault injection](#bench-fault-injection));
- logs one line per check-in, saying what was sent, and never logs secrets.

It is one static binary for Linux (x86-64 or arm64), configured with plain TOML files.

It works beside any network server: the network server carries the traffic, and this server hands out what CUPS carries.

## Contents

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [What the gateway needs](#what-the-gateway-needs)
- [Credential files](#credential-files)
- [Firmware releases](#firmware-releases)
- [Running it](#running-it)
- [Bench fault injection](#bench-fault-injection)
- [Building and testing](#building-and-testing)
- [Compatibility](#compatibility)
- [Related projects](#related-projects)
- [Security](#security)
- [Licence](#licence)

## Quick start

1. Build it (or take a release archive):

   ```sh
   cargo build --release        # target/release/cups-server
   ```

2. Make a configuration folder from the example set:

   ```sh
   cp -r examples /etc/cups-server
   cd /etc/cups-server
   ```

3. Give the server a certificate. Gateways check it against their `cups.trust`, so its name must be the host name in their `cups.uri`. For a private CA:

   ```sh
   mkdir -p tls
   openssl ecparam -name prime256v1 -genkey -noout -out tls/ca.key
   openssl req -x509 -new -key tls/ca.key -subj "/CN=CUPS CA" -days 3650 -out tls/ca.crt
   openssl ecparam -name prime256v1 -genkey -noout -out tls/server.key
   openssl req -new -key tls/server.key -subj "/CN=cups.example.net" -out tls/server.csr
   printf 'subjectAltName=DNS:cups.example.net\nextendedKeyUsage=serverAuth\n' > tls/server.ext
   openssl x509 -req -in tls/server.csr -CA tls/ca.crt -CAkey tls/ca.key -CAcreateserial \
       -days 825 -extfile tls/server.ext -out tls/server.crt
   ```

   `tls/ca.crt` is what each gateway gets as `cups.trust`.

4. Edit `server.toml`, write one file per gateway in `gateways/`, and check the set:

   ```sh
   cups-server --check -c /etc/cups-server/server.toml
   ```

   Every problem is listed with its file and line, for example
   `gateways/0016c001ff10a235.toml:12: cert_sha256 needs client_ca in server.toml`.

5. Run it:

   ```sh
   cups-server -c /etc/cups-server/server.toml
   ```

## Configuration

A configuration set is a folder:

```text
server.toml             listen address, TLS files, folders, log level
gateways/<eui>.toml     one per gateway, named by its EUI (16 hex digits)
releases/<name>.toml    one per firmware release; gateways name it
```

Relative paths in any of these files are relative to the folder that holds `server.toml`. Unknown keys are errors, so a misspelt key is caught rather than ignored. The files in `examples/` are commented and complete; the reference follows.

### `server.toml`

| Key | Required | Meaning |
| --- | --- | --- |
| `listen` | yes | `address:port` to listen on, for example `"0.0.0.0:6040"` |
| `cert` | yes | The server's certificate chain, PEM, leaf first |
| `key` | yes | The server's private key, PEM |
| `client_ca` | no | The CA that signs gateway client certificates, PEM. Without it, the server asks for no client certificate, so every gateway must use a token |
| `gateways` | no | Folder of gateway files (default `gateways`) |
| `releases` | no | Folder of release files (default `releases`). It may be absent if no release is served |
| `log_level` | no | `error`, `warn`, `info` (default), `debug` or `trace` |
| `[test]` | no | Bench fault injection, see [below](#bench-fault-injection) |

### `gateways/<eui>.toml`

The file name is the gateway EUI as 16 hex digits, for example `0016c001ff10a235.toml`. A gateway without a file is refused.

| Key | Meaning |
| --- | --- |
| `cups_uri` | The CUPS URI the gateway should have (`https://` or `http://`, up to 255 bytes) |
| `tc_uri` | The network-server URI it should have (`wss://` or `ws://`, up to 255 bytes) |
| `release` | The release it should run: the name of a file in `releases/`, without `.toml` |
| `[auth]` | How the gateway proves it is this gateway: exactly one of `cert_sha256` and `token_sha256` |
| `[cups_cred]` | The credential set it should use for this CUPS server |
| `[tc_cred]` | The credential set it should use for its network server |

Every key except `[auth]` is optional, and whatever is left out is never sent. Plain keys must come before the first `[section]`, as TOML requires.

**`[auth]`** holds digests, never the secrets themselves:

- `cert_sha256`: the SHA-256 of the client certificate the gateway connects with, as 64 hex digits (colons between bytes are allowed). The certificate must also be signed by `client_ca`.

  ```sh
  openssl x509 -in gateway.crt -outform DER | sha256sum
  ```

- `token_sha256`: the SHA-256 of the token the gateway sends in `Authorization: Bearer <token>`. Hash the token alone, without `Bearer `:

  ```sh
  printf %s "$TOKEN" | sha256sum
  ```

**`[cups_cred]` and `[tc_cred]`** each have:

| Key | Meaning |
| --- | --- |
| `trust` | The CA certificate the gateway checks that server against (PEM or DER) |
| `crt`, `key` | The gateway's client certificate and private key for that server (PEM or DER), together |
| `token` | Instead of `crt` and `key`: a file holding the header line(s) the gateway sends, for example `Authorization: Bearer NNSXS.…` |

With only `trust`, the gateway authenticates the server but not itself.

### `releases/<name>.toml`

| Key | Required | Meaning |
| --- | --- | --- |
| `model` | yes | The model gateways report. Only gateways reporting exactly this are offered the release |
| `version` | yes | The version the image carries. A gateway already reporting it is not offered it again |
| `image` | yes | The firmware image |
| `signature` | yes | Its signature file, or a list of them, one per signing key (see [Firmware releases](#firmware-releases)) |
| `from_versions` | no | Offer it only to gateways running one of these versions. `*` stands for any run of characters, `?` for one |

## What the gateway needs

A Basic Station gateway reaches the server with files in its home folder. Other implementations may keep them elsewhere, but need the same things:

| File | Contents |
| --- | --- |
| `cups.uri` | `https://<server name>:<port>` |
| `cups.trust` | The CA of the server's certificate (`tls/ca.crt` in the quick start) |
| `cups.crt`, `cups.key` | Its client certificate and key, for `cert_sha256` gateways |
| `cups.key` alone | `Authorization: Bearer <token>`, for `token_sha256` gateways |
| `sig-0.key` … | The public keys of the keys releases are signed with (64 raw bytes each) |

Once it has checked in, the gateway has what its file here says, including new CUPS credentials if `[cups_cred]` is set. It uses those from the next check-in on.

## Credential files

The server sends a credential set as Basic Station expects it: the trust, the client certificate and the client key, each as one DER object, or the trust and a token. The gateway reports a CRC of what it stored, and the server compares it with the CRC of the configured set to decide whether to send the set. Both sides therefore have to produce exactly the same bytes, so the server normalises the files the same way as Basic Station's own test server:

- **PEM or DER** both work. From PEM, the server takes the DER inside the first block of the right kind, so line endings, trailing spaces and text around the block don't matter.
- **A trust file with several certificates** sends only the first: the gateway reads one certificate per part.
- **Keys** can be SEC1 (`EC PRIVATE KEY`), PKCS#8 (`PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`). An `EC PARAMETERS` block before the key, as `openssl ecparam -genkey` writes, is skipped. Encrypted keys are refused.
- **A PKCS#8 P-256 key is refused**, with a message. It is 138 bytes of DER, a length whose one-byte long form the station misreads. The parts of the set then add up to more than the whole, so the station logs `Lengths do not align` and ignores the entire set. Convert the key to SEC1 first:

  ```sh
  openssl ec -in key.pem -out key-sec1.pem
  ```

- **Tokens** have surrounding whitespace removed and end in CRLF. Each line must be `Name: value`.

The checks run when the files are loaded, so a bad file is reported at start or at reload, never at the gateway.

## Firmware releases

A release is an image and one or more signatures. The server never signs anything: the private key stays wherever releases are signed.

A signature file holds the 4-byte CRC-32 (little-endian) of the signing key's 64-byte raw public key, then the DER ECDSA P-256 signature over the SHA-512 of the image. That is exactly the signature segment Basic Station verifies. Any signing tool can write it; with `openssl` alone:

```sh
openssl ec -in signing-key.pem -pubout -outform DER | tail -c 64 > sig-0.key   # the gateway's key file
openssl dgst -sha512 -sign signing-key.pem image.bin > image.der
python3 -c 'import sys,zlib,struct; k=open("sig-0.key","rb").read(); d=open("image.der","rb").read();
sys.stdout.buffer.write(struct.pack("<I", zlib.crc32(k)) + d)' > image.bin.sig
```

A gateway is offered a release when all of these hold:

1. its file names the release;
2. it reports the release's `model`;
3. it doesn't already report the release's `version`;
4. its version matches `from_versions`, if that is set;
5. the release has a signature by one of the keys it reports.

Otherwise the check-in's log line says which rule held the release back. An image without a matching signature is never sent, because the gateway would download it only to refuse it. During a key change, list one signature per key, and gateways holding either key can update.

## Running it

```text
usage: cups-server [-c FILE] [--check]

  -c, --config FILE   server.toml of the configuration set (default: ./server.toml)
      --check         check the whole configuration set and exit
  -V, --version       print the version and exit
  -h, --help          print this help and exit
```

- **Reload:** `SIGHUP` rereads the gateway and release files and the `[test]` section. A set with any error is not applied: the server logs each error and keeps serving the previous set. Changes to `listen`, `cert`, `key`, `client_ca` and `log_level` apply after a restart.
- **Stop:** `SIGTERM` or `SIGINT`.
- **Logs** go to standard output, one line per check-in:

  ```text
  INFO sent tc_uri tc_cred(446 B, crc e1ee44c9) signature(key 11223344) image(linux-1.0.0 1.0.0, 1048576 B) (1049063 B) remote=192.0.2.7:40112 gw=0016c001ff10a235 model=linux package=0.9.0
  INFO sent nothing (14 B) remote=192.0.2.7:40188 gw=0016c001ff10a235 model=linux package=1.0.0
  WARN unknown gateway: no gateways/0016c001ff10a299.toml remote=192.0.2.9:51022 gw=0016c001ff10a299
  ```

- **Memory:** each release image is held in memory once, however many gateways download it.

A systemd unit:

```ini
[Unit]
Description=CUPS server for Basic Station gateways
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/cups-server -c /etc/cups-server/server.toml
ExecReload=/bin/kill -HUP $MAINPID
DynamicUser=yes
ProtectSystem=strict
ReadOnlyPaths=/etc/cups-server
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The configuration folder holds private keys and tokens, so it should be readable only by the server.

## Bench fault injection

For testing how gateways cope with a failing server, `server.toml` can have a `[test]` section:

| Key | Fault |
| --- | --- |
| `reject = 503` | Answer every request with this HTTP error status (400 to 599) and no body |
| `drop_connection = true` | Close the connection without answering |
| `truncate_after = 1000` | Send only this many bytes of each answer, then close; `Content-Length` still announces the whole answer |
| `corrupt_signature = true` | Flip one bit of every firmware signature |
| `ignore_gateway_keys = true` | Offer a release even when the gateway holds none of its keys, with its first signature |
| `omit_signature = true` | Send firmware images without their signature |

Faults apply to every gateway, but only after it has authenticated. While a fault is on, every request logs a warning. Never set one on a server that real gateways use.

## Building and testing

`ci.sh` runs everything CI runs: formatting, lints, tests, the dependency policy and static builds for both targets. `ci.sh release` also makes one archive per target in `dist/`, with the binary, this README, the examples, `LICENSE` and `THIRD-PARTY-LICENSES`. It needs the toolchain in `rust-toolchain.toml`, [cargo-deny](https://github.com/EmbarkStudios/cargo-deny), [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) with [zig](https://ziglang.org/), and [cargo-about](https://github.com/EmbarkStudios/cargo-about) for releases.

The tests:

- **`cargo test`** covers request parsing, segment encoding, credential normalisation, configuration errors, authentication, the release rules, the faults, and the listener over real TLS.
- **Golden tests** compare the credential sets and CRCs byte for byte with those Basic Station's own test server (`pysys/tcutils.py`) builds from the same files. `tests/golden/generate.py <basicstation checkout>` regenerates them. The keys in `tests/golden/inputs/` were made for these tests and secure nothing.
- **`tests/station/run.sh`** builds Basic Station's Linux station with its simulated radio and runs it against this server. It checks that the station stores the URIs and credential sets, then gets nothing on its next check-in. It also checks that a signed image is verified and run by Basic Station's own code, and that a corrupted signature is refused. It needs git, make, a C compiler, openssl and python3, and network access on its first run.

The dependency policy (`deny.toml`) allows MIT, Apache-2.0, BSD-2-Clause and BSD-3-Clause, with four named exceptions for the TLS stack: `ring` (ISC parts), `rustls-webpki` and `untrusted` (ISC), and `unicode-ident` (Unicode-3.0, compile time only).

How to install the tools, regenerate the golden files and make a release is in [CONTRIBUTING.md](CONTRIBUTING.md). Changes between versions are in [CHANGELOG.md](CHANGELOG.md).

## Compatibility

- **Gateways:** Basic Station's CUPS protocol as Basic Station 2.0.6 implements it (`src/cups.c`). `tests/station/run.sh` checks it against the station built from the [xoseperez fork](https://github.com/xoseperez/basicstation), commit `30504cd` unless `BASICSTATION_COMMIT` says otherwise.
- **Station limits the server works around:** it refuses a PKCS#8 P-256 key and sends only the first certificate of a trust file (see [Credential files](#credential-files)).
- **[stationd](https://github.com/RAKWireless/stationd)** (named `rak-basicstation` before 0.4.0) takes the URIs and credential sets but never installs a firmware image. It reports its CPU architecture as `model` (`aarch64`, `arm`, `mips`, `x86_64`) and `stationd v0.4.0 (concentratord backend)` or `(semtech_udp backend)` as its version. Don't name a release in a stationd gateway's file: its version never changes, so it would be sent the image on every check-in and throw it away.
- **Platforms:** static binaries for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`. Building from source needs Rust 1.85 or later (`rust-version` in `Cargo.toml`); CI uses the toolchain pinned in `rust-toolchain.toml`.

## Related projects

- [LoRa Basics Station](https://github.com/lorabasics/basicstation): the gateway software. The golden tests compare against its test server, `pysys/tcutils.py`.
- [xoseperez/basicstation](https://github.com/xoseperez/basicstation): the fork `tests/station/run.sh` builds by default.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, not in a public issue.

## Licence

BSD-3-Clause. See `LICENSE`. Third-party crates keep their own licences; release archives list them in `THIRD-PARTY-LICENSES`.
