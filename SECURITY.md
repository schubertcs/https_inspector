# Security Policy

## Supported versions

Only the [latest release](https://github.com/schubertcs/https_inspector/releases/latest) gets security fixes. Fixes are made on the `main` branch and published in a new release; older releases are not updated. Please make sure the problem still exists in the latest release or on the latest `main` before reporting it.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions or pull requests.**

Report them privately through GitHub instead:

1. Go to the [Security tab](https://github.com/schubertcs/https_inspector/security) of this repository.
2. Click **Report a vulnerability** ([direct link](https://github.com/schubertcs/https_inspector/security/advisories/new)).

Helpful information to include:

- The version or commit you tested
- What the problem is and its impact
- Steps to reproduce: the command line, and if possible a test server setup or certificate that triggers the problem
- Whether you would like to be credited, and under which name

## What to expect

- You will get a first response within **7 days**.
- I will confirm whether the problem is accepted and keep you updated on the progress of a fix. The timeline for a fix depends on the severity and complexity and is agreed with you.
- Once a fix is available, the vulnerability is published as a [GitHub Security Advisory](https://github.com/schubertcs/https_inspector/security/advisories), with a CVE where appropriate. Reporters are credited unless they prefer not to be.

Please give me a reasonable amount of time to fix the problem before disclosing it publicly.

This is a hobby project maintained in my spare time, so please be patient.

## Scope

HTTPS Inspector is a diagnostic tool that connects to servers you point it at. Because people rely on its verdicts, these count as vulnerabilities:

- **Wrong "all good" results**: an insecure configuration reported without an error, for example an untrusted or expired certificate chain, a hostname mismatch or a deprecated TLS version
- **Problems caused by a malicious server**: crashes, panics, excessive memory or CPU use, or output manipulation such as injected terminal escape sequences
- **Leaking data** to a server in a way the documentation does not describe, for example sending credentials from the URL despite a failed certificate check
- **Vulnerable dependencies** that affect HTTPS Inspector and are not yet reported by the [Dependencies workflow](https://github.com/schubertcs/https_inspector/actions/workflows/deny.yml)

Out of scope:

- Security problems of the servers you scan with HTTPS Inspector. Please report those to the server's operator.
- Vulnerabilities in OpenSSL or other dependencies themselves. Please report those to the respective project. If HTTPS Inspector uses them in a way that makes it vulnerable, that is in scope.
- A server that responds slowly and makes the tool wait until its timeout (`--timeout`)
