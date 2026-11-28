# Changelog

All notable changes to the CUPS server. Versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

- **CUPS protocol:** Basic Station's `POST /update-info`. The server sends only the segments that differ from what the gateway reports: CUPS URI, network-server URI, either credential set, and a signed firmware image.
- **Authentication:** each gateway by its client certificate or by a token, as its file in `gateways/` says.
- **Releases:**
  - matched by model, version and `from_versions`;
  - offered only with a signature by a key the gateway holds;
  - never signed by the server.
- **Credentials:** normalised as Basic Station's own test server does it, checked byte for byte by the golden tests. A PKCS#8 P-256 key, which the station misreads, is refused at load.
- **Configuration:** TOML files, checked with `--check` and reloaded on `SIGHUP`. A set with any error is not applied.
- **Bench fault injection:** the `[test]` section of `server.toml`.
- **Builds:** static binaries for Linux x86-64 and arm64, with `THIRD-PARTY-LICENSES` in each release archive.
