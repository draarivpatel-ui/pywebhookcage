# Changelog

## 1.0.0

Initial release.

- Constant-time HMAC-SHA256 signing and verification for GitHub, Stripe, Slack, and Standard Webhooks.
- Key rotation, timestamp windows, strict canonical decoders, and bounded candidate signatures.
- Atomic bounded replay protection with TTL and fail-closed capacity errors.
- Strict outbound webhook URL validator with SSRF defenses.
- Raw-byte body enforcement, typed package metadata, CLI, examples, and distribution checks.
