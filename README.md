# HTTPS Inspector 🔍

[![CI](https://github.com/schubertcs/https_inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/schubertcs/https_inspector/actions/workflows/ci.yml)
[![Dependencies](https://github.com/schubertcs/https_inspector/actions/workflows/deny.yml/badge.svg)](https://github.com/schubertcs/https_inspector/actions/workflows/deny.yml)
[![CodeQL](https://github.com/schubertcs/https_inspector/actions/workflows/codeql.yml/badge.svg)](https://github.com/schubertcs/https_inspector/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/schubertcs/https_inspector/badge)](https://scorecard.dev/viewer/?uri=github.com/schubertcs/https_inspector)

A command-line tool for diagnosing and inspecting HTTPS/TLS certificates and connections. Perfect for troubleshooting SSL/TLS issues, certificate chain problems, and general HTTPS connectivity.

## Features

- **Connectivity Check**: Verify basic HTTPS/TLS handshake success and the HTTP status; redirects are reported, not followed
- **Certificate Chain Extraction**: Fetch and display the certificate chain exactly as the server sends it
- **Certificate Date Validation**: Check if certificates are currently valid and warn about expiration within 30 days
- **Hostname Verification**: Validate that the leaf certificate matches the target hostname (DNS SANs with wildcard support, IP address SANs, CN only for certificates without DNS SANs)
- **Chain Trust Verification**: Verify that the certificate chain is trusted against system root certificates
- **TLS Protocol Version Check**: Determine the negotiated TLS version and flag servers that only support deprecated versions (SSLv3, TLS 1.0, TLS 1.1)
- **WebSocket (WSS) Upgrade Check**: Perform an RFC 6455 WebSocket upgrade over TLS and validate response headers (`101`, `Upgrade`, `Connection`, `Sec-WebSocket-Accept`, subprotocol)
- **Verbose Output**: Detailed certificate information including serial numbers, validity dates, and full X.509 subject/issuer names
- **Script friendly**: Exit status `1` if any check reports an error

## Installation

### Pre-built binaries

Download the archive for your platform from the [latest release](https://github.com/schubertcs/https_inspector/releases/latest):

| Platform | Archive |
|----------|---------|
| Linux x86_64 | `https_inspector-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 | `https_inspector-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS (Apple Silicon) | `https_inspector-<version>-aarch64-apple-darwin.tar.gz` |

The binaries contain their own statically linked OpenSSL, so no OpenSSL package is needed. The Linux binaries are fully static and run on any distribution. Each archive also contains `THIRD_PARTY_LICENSES.txt` with the licenses of the included code.

Check the download, then unpack it (example for Linux x86_64 and version 0.1.0):

```bash
# Checksum (on macOS: shasum -a 256 --check --ignore-missing SHA256SUMS)
sha256sum --check --ignore-missing SHA256SUMS
# Build provenance: proves that the archive was built by this repository's release workflow
gh attestation verify https_inspector-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo schubertcs/https_inspector

tar -xzf https_inspector-0.1.0-x86_64-unknown-linux-musl.tar.gz
./https_inspector-0.1.0-x86_64-unknown-linux-musl/https_inspector --version
```

The macOS binary is not signed by Apple. If you downloaded it with a browser, macOS blocks it. To allow it, remove the quarantine attribute: `xattr -d com.apple.quarantine https_inspector`. Downloads with `curl` are not affected.

To build the binary yourself instead, see below.

### Prerequisites

To build from source you need:

- Rust 1.92+ (2024 edition)
- OpenSSL libraries (for linking)

On Ubuntu/Debian:

```bash
sudo apt-get install libssl-dev
```

On macOS (with Homebrew):

```bash
brew install openssl
```

### Build from Source

```bash
git clone https://github.com/schubertcs/https_inspector.git
cd https_inspector
cargo build --release
```

The binary will be available at `target/release/https_inspector`.

By default the binary uses the system's OpenSSL. To compile OpenSSL from source and link it statically instead (as the release binaries do), enable the `vendored-openssl` feature. This needs a C compiler, `perl` and `make`, but no OpenSSL development package:

```bash
cargo build --release --features vendored-openssl
```

## Usage

### Basic Usage (HTTPS)

```bash
./https_inspector https://example.com
```

### Basic Usage (WSS)

Inspect a WebSocket endpoint over TLS:

```bash
./https_inspector wss://example.com/socket
```

For `wss://` targets the TLS protocol version and certificate chain are checked as for HTTPS, followed by the WebSocket upgrade.

Inspect a WebSocket endpoint with query parameters. Important: quote or escape `&` in shells like bash/zsh so it is not treated as a background operator:

```bash
# Option 1: quote the whole URL
./https_inspector 'wss://example.com/socket?channel=1&notify_self'

# Option 2: escape ampersand
./https_inspector wss://example.com/socket?channel=1\&notify_self
```

Both commands run synchronously; if you see your shell prompt return immediately with a job like `[1] 12345`, it means the `&` was not quoted/escaped and your shell backgrounded the process.

> **Note:** To be able to inspect misconfigured servers, the upgrade request is sent even if the server certificate cannot be verified. If the URL contains a query string, a warning is printed in that case. Do not put real credentials or tokens into the URL while the certificate problem persists.

### Specify Custom Timeout

```bash
./https_inspector example.com --timeout 30
```

The timeout limits each connection as a whole (TCP connect, TLS handshake and response), so a slow or stalling server cannot keep the tool waiting longer than that.

### Verbose Output

```bash
./https_inspector example.com --verbose
```

### Examples

Inspect a healthy domain (with automatic `https://` prefix):

```bash
$ https_inspector badssl.com
=== Basic Connection ===
NOTE: TLS Handshake was successful
NOTE: HTTP status code: 200 OK

=== TLS Protocol Version ===
NOTE: Server uses TLS 1.2, which is secure. Enabling TLS 1.3 is recommended for better performance and security.

=== Certificate Chain ===
NOTE: Extracted the following Certificate Chain:
 0: CN=*.badssl.com ← C=US, O=Let's Encrypt, CN=YR2 (Dec  1 20:02:53 2026 GMT → Mar  1 20:02:52 2027 GMT)
 1: C=US, O=Let's Encrypt, CN=YR2 ← C=US, O=ISRG, CN=Root YR (Sep  3 00:00:00 2025 GMT → Sep  2 23:59:59 2028 GMT)
 2: C=US, O=ISRG, CN=Root YR ← C=US, O=Internet Security Research Group, CN=ISRG Root X1 (May 13 00:00:00 2026 GMT → Sep  2 23:59:59 2032 GMT)
NOTE: Certificate chain is valid now
NOTE: No certificate in the chain expires within the next 30 days
NOTE: Certificate chain is trusted
$ echo $?
0
```

Inspect a server with an expired certificate:

```bash
$ https_inspector expired.badssl.com
...
=== Certificate Chain ===
NOTE: Extracted the following Certificate Chain:
 0: OU=Domain Control Validated, OU=PositiveSSL Wildcard, CN=*.badssl.com ← C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Domain Validation Secure Server CA (Apr  9 00:00:00 2015 GMT → Apr 12 23:59:59 2015 GMT)
 1: C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Domain Validation Secure Server CA ← C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Certification Authority (Feb 12 00:00:00 2014 GMT → Feb 11 23:59:59 2029 GMT)
 2: C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Certification Authority ← C=SE, O=AddTrust AB, OU=AddTrust External TTP Network, CN=AddTrust External CA Root (May 30 10:48:38 2000 GMT → May 30 10:48:38 2020 GMT)
ERROR: [0] Certificate expired (not_after = Apr 12 23:59:59 2015 GMT)
ERROR: [2] Certificate expired (not_after = May 30 10:48:38 2020 GMT)
ERROR: Certificate chain is not trusted: certificate has expired
$ echo $?
1
```

With verbose output, the certificate chain is shown in detail:

```bash
$ https_inspector badssl.com --verbose
...
=== Certificate Chain ===
NOTE: Extracted the following Certificate Chain:
 0: Subject:  [commonName = "*.badssl.com"]
    Issuer:   [countryName = "US", organizationName = "Let's Encrypt", commonName = "YR2"]
    Valid:    Dec  1 20:02:53 2026 GMT to Mar  1 20:02:52 2027 GMT
    Serial:   515654267566446028717121205730112032093434
 1: Subject:  [countryName = "US", organizationName = "Let's Encrypt", commonName = "YR2"]
    Issuer:   [countryName = "US", organizationName = "ISRG", commonName = "Root YR"]
    Valid:    Sep  3 00:00:00 2025 GMT to Sep  2 23:59:59 2028 GMT
    Serial:   104661869709039935805224238423219745561
 2: Subject:  [countryName = "US", organizationName = "ISRG", commonName = "Root YR"]
    Issuer:   [countryName = "US", organizationName = "Internet Security Research Group", commonName = "ISRG Root X1"]
    Valid:    May 13 00:00:00 2026 GMT to Sep  2 23:59:59 2032 GMT
    Serial:   322064809926559212792997219556942571935
NOTE: Certificate chain is valid now
NOTE: No certificate in the chain expires within the next 30 days
NOTE: Certificate chain is trusted
```

### Supported URL schemes

- `https://` runs the connectivity, TLS protocol version and certificate chain checks
- `wss://` runs the TLS protocol version and certificate chain checks, followed by the WebSocket upgrade check
- The plaintext schemes `http://` and `ws://` are rejected, since there is no TLS to inspect
- Any other scheme is rejected as unsupported with a clear error

If you pass a bare host like `example.com` or `example.com:8443`, it is normalized to `https://example.com/` or `https://example.com:8443/`.

### Exit status

| Status | Meaning |
|--------|---------|
| `0` | All checks ran without errors (warnings may be present) |
| `1` | At least one check reported an error, or the target could not be parsed |
| `2` | Invalid command-line arguments |

### Tests

```bash
cargo test
```

The tests run offline: TLS and WebSocket behaviour is tested against in-process servers with generated certificates.

There is an additional, optional integration test that performs a WebSocket upgrade against a public echo service. It is disabled by default because it needs network access and depends on that service being available. To run it:

```bash
cargo test --features wss_integration --test wss_integration
```

### Continuous integration and security checks

Every push to `main` and every pull request runs these GitHub Actions workflows:

| Workflow | What it checks |
|----------|----------------|
| [CI](.github/workflows/ci.yml) | `cargo fmt`, `cargo clippy` (warnings are errors) and the tests, on stable Rust and on the minimum supported version (1.92), and with vendored OpenSSL on Linux and macOS |
| [Dependencies](.github/workflows/deny.yml) | [cargo-deny](https://github.com/EmbarkStudios/cargo-deny): RustSec advisories, unmaintained or yanked crates, licenses and crate sources (configured in [`deny.toml`](deny.toml)); also runs daily |
| [CodeQL](.github/workflows/codeql.yml) | Static analysis of the Rust code and of the workflows; also runs weekly |
| [OpenSSF Scorecard](.github/workflows/scorecard.yml) | Repository security practices; runs on `main` and weekly |

[Dependabot](.github/dependabot.yml) proposes weekly updates for Cargo dependencies and GitHub Actions. Actions are pinned to commit SHAs.

To run the same checks locally before pushing:

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo install --locked cargo-deny   # once
cargo deny check
```

### Releases

Releases are managed by [release-please](https://github.com/googleapis/release-please) in the [Release](.github/workflows/release.yml) workflow:

1. Every push to `main` updates a release PR. The PR bumps the version according to the [Conventional Commits](https://www.conventionalcommits.org) since the last release, and adds them to `CHANGELOG.md`.
2. Merging the release PR creates the tag and a draft GitHub Release.
3. The workflow then builds the binaries with vendored OpenSSL and without a build cache. It uploads them to the draft release, together with `SHA256SUMS` and build provenance attestations.
4. The draft release is checked and published by hand.

Pull requests that change the release setup (the workflow, `Cargo.toml`, `Cargo.lock`, `about.toml` or `about.hbs`) run the same builds without releasing anything.

## Understanding the Output

### Messages

Messages are printed in the order in which each check produced them.

- **ERROR**: Critical issue that needs attention (e.g., hostname mismatch, expired certificate, untrusted chain)
- **WARN**: Warning about upcoming or potential issues (e.g., certificate expires within 30 days, redirect to plaintext HTTP)
- **NOTE**: Informational message (e.g., certificate is currently valid, negotiated TLS version)

Text received from the server (e.g. certificate names) is printed with control characters escaped, so a server cannot inject terminal escape sequences.

### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| `TLS handshake failed` | Server not accepting TLS connections | Check host and port, verify firewall |
| `unexpected EOF. The server closed the connection during the TLS handshake...` | The server, or a firewall or proxy on the way, dropped the connection mid-handshake (e.g. overload or rate limiting) | Not a problem of https_inspector; retry later or check the server and the network path |
| `Leaf certificate does not match hostname` | Certificate SANs don't match the target | Check certificate is deployed correctly |
| `Certificate expired` | Certificate validity period has ended | Renew certificate on server |
| `Certificate chain is not trusted: unable to get local issuer certificate` | Server does not send the intermediate certificates | Configure the server to send the full chain |
| `Certificate chain is not trusted: self-signed certificate` | Certificate is not issued by a trusted CA | Use a certificate from a trusted CA, or install your private root CA |
| `Server requires a deprecated TLS version` | Server only supports SSLv3/TLS 1.0/TLS 1.1 | Enable TLS 1.2 and TLS 1.3 on the server |

## Troubleshooting

### Certificate verification fails
Trust is verified against these root certificates:
- If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set to an existing file or directory: only those (plus OpenSSL's built-in default locations)
- Otherwise: OpenSSL's built-in default locations plus the usual system locations, e.g. `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu), `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL) or `/etc/ssl/cert.pem` (macOS)

If you get trust errors although the certificate is valid:
- Ensure your system CA certificates are up-to-date
- On macOS, certificates you added to the keychain (e.g. a company CA) are not used. Add them to a PEM file and point `SSL_CERT_FILE` to it
- For a private CA, set `SSL_CERT_FILE` or `SSL_CERT_DIR` to include it

### Connection timeouts
- Increase the timeout with `--timeout <seconds>`
- Check network connectivity: `ping example.com`
- Verify port 443 is accessible: `nc -vz example.com 443`

### Hostname mismatch errors
- Verify you're connecting to the correct hostname
- Check for typos in the URL
- List the names the certificate is valid for:
  `openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName`
