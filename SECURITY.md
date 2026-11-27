# Security policy

## Supported versions

The latest release on the `main` branch is supported. Older releases receive fixes only when the maintainer explicitly backports them.

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Use the GitHub Security Advisories form at <https://github.com/draarivpatel-ui/pywebhookcage/security/advisories/new> and include:

- the affected version and commit;
- a minimal proof of concept;
- the security impact and attacker model;
- whether the issue concerns verification, replay defense, URL validation, packaging, or documentation.

Do not include real webhook secrets, live endpoints, customer data, or personal data in a report.

## Scope

In scope:

- signature bypasses, canonicalization errors, timing-sensitive comparison mistakes, and key rotation confusion;
- timestamp-window and replay-protection bypasses;
- SSRF validator bypasses, including alternate IP notation, DNS policy confusion, and non-global IPv6 targets;
- package or CLI behavior that leaks secret material.

Out of scope:

- compromising a system that already knows the shared secret;
- weak secrets chosen by an application;
- failure of an application to preserve exact raw request bytes;
- DNS rebinding after validation when the application does not use connection-time pinning;
- denial of service that requires already trusted local access.

## Response

Reports are triaged as soon as practical. Coordinated disclosure is preferred after a fix and release are available.
