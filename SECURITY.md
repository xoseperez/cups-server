# Security policy

The CUPS server hands gateways their credentials and firmware, so a flaw in it can affect every gateway that checks in. Please report suspected vulnerabilities privately.

## Reporting

Use GitHub's private vulnerability reporting on this repository: **Security → Report a vulnerability**. Don't open a public issue for a vulnerability.

Please include:

- **The version:** `cups-server --version`, or the commit;
- **How to reproduce it:** a configuration set and the request, with any real keys, tokens and certificates removed;
- **What an attacker gains:** for example another gateway's credentials, an image a gateway shouldn't get, or a crash.

## Supported versions

Fixes go into the latest release only.

## Scope

**In scope:** the server itself. That covers:

- TLS and gateway authentication;
- request parsing;
- credential and release handling;
- configuration loading;
- its dependencies, as built into the release binaries.

**Out of scope:**

- **Basic Station:** report its bugs to its maintainers.
- **Deployment mistakes:** for example a configuration folder others can read, or `[test]` faults left on in production.
- **Test keys:** the keys, certificates and tokens in `tests/` exist only for testing and secure nothing.

## What the server does to limit harm

- **Signing keys:** it never holds a private signing key. Releases carry signatures made beforehand, and an image without a signature by a key the gateway holds is never sent.
- **Gateway secrets:** it checks gateways against digests of their client certificates and tokens. It never stores what a gateway authenticates with, and it logs no secrets.
- **Bad configuration:** a set with any error is refused at start and at reload. The previous set stays in use.
- **Dependencies:** CI checks every one for known advisories (`cargo deny check`), and every build uses the locked versions.
