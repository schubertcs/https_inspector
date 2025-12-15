# HTTPS Inspector 🔍

A command-line tool for diagnosing and inspecting HTTPS/TLS certificates and connections. Perfect for troubleshooting SSL/TLS issues, certificate chain problems, and general HTTPS connectivity.

## Features

- **Connectivity Check**: Verify basic HTTPS/TLS handshake success
- **Certificate Chain Extraction**: Fetch and display the complete certificate chain from a server
- **Certificate Date Validation**: Check if certificates are currently valid and warn about upcoming expiration
- **Hostname Verification**: Validate that the leaf certificate matches the target hostname (including wildcard support)
- **Chain Trust Verification**: Verify that the certificate chain is trusted against system root certificates
- **Verbose Output**: Detailed certificate information including serial numbers, validity dates, and full X.509 details

## Installation

### Prerequisites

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
git clone https://github.com/yourusername/https_inspector.git
cd https_inspector cargo build --release
```

The binary will be available at `target/release/https_inspector`.

## Usage

### Basic Usage

```bash
./https_inspector https://example.com
```

### Specify Custom Timeout

```bash
./https_inspector example.com --timeout 30
```

### Verbose Output

```bash
./https_inspector example.com --verbose
```

### Examples

Inspect a domain (with automatic `https://` prefix):

```bash
$ https_inspector example.com
=== Basic Connection ===
NOTE: TLS Handshake was successful
NOTE: HTTP status code: 200 OK

=== Certificate Chain ===
NOTE: Extracted the following Certificate Chain:
 0: C=US, ST=California, L=Los Angeles, O=Internet Corporation for Assigned Names and Numbers, CN=*.example.com ← C=US, O=DigiCert Inc, CN=DigiCert Global G3 TLS ECC SHA384 2020 CA1 (Jan 15 00:00:00 2025 GMT → Jan 15 23:59:59 2026 GMT)
 1: C=US, ST=California, L=Los Angeles, O=Internet Corporation for Assigned Names and Numbers, CN=*.example.com ← C=US, O=DigiCert Inc, CN=DigiCert Global G3 TLS ECC SHA384 2020 CA1 (Jan 15 00:00:00 2025 GMT → Jan 15 23:59:59 2026 GMT)
 2: C=US, O=DigiCert Inc, CN=DigiCert Global G3 TLS ECC SHA384 2020 CA1 ← C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root G3 (Apr 14 00:00:00 2021 GMT → Apr 13 23:59:59 2031 GMT)
NOTE: Certificate chain is valid now
NOTE: Certificate chain is valid in one month
NOTE: Certificates chain is trusted
```

With verbose output:

```bash
$ https_inspector example.com --verbose
=== Basic Connection ===
NOTE: TLS Handshake was successful
NOTE: HTTP status code: 200 OK

=== Certificate Chain ===
NOTE: Extracted the following Certificate Chain:
 0: Subject:  [countryName = "US", stateOrProvinceName = "California", localityName = "Los Angeles", organizationName = "Internet Corporation for Assigned Names and Numbers", commonName = "*.example.com"]
    Issuer:   [countryName = "US", organizationName = "DigiCert Inc", commonName = "DigiCert Global G3 TLS ECC SHA384 2020 CA1"]
    Valid:    Jan 15 00:00:00 2025 GMT to Jan 15 23:59:59 2026 GMT
    Serial:   14416812407440461216471976375640436634
 1: Subject:  [countryName = "US", stateOrProvinceName = "California", localityName = "Los Angeles", organizationName = "Internet Corporation for Assigned Names and Numbers", commonName = "*.example.com"]
    Issuer:   [countryName = "US", organizationName = "DigiCert Inc", commonName = "DigiCert Global G3 TLS ECC SHA384 2020 CA1"]
    Valid:    Jan 15 00:00:00 2025 GMT to Jan 15 23:59:59 2026 GMT
    Serial:   14416812407440461216471976375640436634
 2: Subject:  [countryName = "US", organizationName = "DigiCert Inc", commonName = "DigiCert Global G3 TLS ECC SHA384 2020 CA1"]
    Issuer:   [countryName = "US", organizationName = "DigiCert Inc", organizationalUnitName = "www.digicert.com", commonName = "DigiCert Global Root G3"]
    Valid:    Apr 14 00:00:00 2021 GMT to Apr 13 23:59:59 2031 GMT
    Serial:   14626237344301700912191253757342652550
NOTE: Certificate chain is valid now
NOTE: Certificate chain is valid in one month
NOTE: Certificates chain is trusted
```

## Understanding the Output

### Messages

- **ERROR**: Critical issue that needs attention (e.g., hostname mismatch, expired certificate)
- **WARN**: Warning about upcoming issues (e.g., certificate expires within 30 days)
- **NOTE**: Informational message (e.g., certificate is currently valid)

### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| `TLS handshake failed` | Server not accepting TLS connections | Check host and port, verify firewall |
| `Leaf certificate does not match hostname` | Certificate CN/SAN doesn't match target | Check certificate is deployed correctly |
| `Certificate expired` | Certificate validity period has ended | Renew certificate on server |
| `Certificates chain is not trusted` | Chain doesn't validate against root CAs | Install intermediate certs or update system CA bundle |

## Troubleshooting

### Certificate verification fails
If you get trust errors on systems with custom CA bundles:
- Ensure your system CA certificates are up-to-date
- On macOS, check Security.framework integration
- On Linux, verify `/etc/ssl/certs/ca-certificates.crt` exists

### Connection timeouts
- Increase the timeout with `--timeout <seconds>`
- Check network connectivity: `ping example.com`
- Verify port 443 is accessible: `telnet example.com 443`

### Hostname mismatch warnings
- Verify you're connecting to the correct hostname
- Check for typos in the URL
- Some servers may have certificates for alternative hostnames (check SANs with `--verbose`)