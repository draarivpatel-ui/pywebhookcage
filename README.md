# pywebhookcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pywebhookcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pywebhookcage)

Zero-dependency webhook signature verification, signing, replay defense, and SSRF-safe outbound URL validation for Python 3.9 and newer.

pywebhookcage treats webhook input as hostile input. Signature verification uses the exact raw request bytes (bounded to one mebibyte), canonical decoders, fixed-length HMAC-SHA256 comparisons through `hmac.compare_digest`, timestamp windows, bounded signature candidate counts, key rotation, and optional atomic replay consumption. Replay keys exclude unauthenticated extra signature candidates. The outbound URL validator rejects private, loopback, link-local, metadata, non-global, transitional, special-registry, and non-canonical IP targets before a webhook is delivered.

## Install

```sh
python3 -m pip install pywebhookcage
```

Python 3.9 or newer is required. Runtime code uses only the Python standard library.

## Quick start

```python
from pywebhookcage import sign_github, verify_github

body = b'{"zen":"exact bytes"}'
secret = b"local-test-secret"

header = sign_github(body, secret)
result = verify_github(body, header, [secret])
print(result.provider, result.secret_index)
```

Never pass parsed JSON, a dictionary, or re-serialized text as the body. The HMAC input is the exact byte sequence received from the sender.

## Providers

### GitHub

```python
from pywebhookcage import sign_github, verify_github

header = sign_github(raw_body, secret)
verify_github(raw_body, header, [old_secret, current_secret])
```

The header format is `sha256=` followed by lowercase hexadecimal when produced by this package. Verification accepts either hexadecimal case but rejects malformed length, whitespace, prefixes, and non-hexadecimal characters.

### Stripe

```python
from pywebhookcage import sign_stripe, verify_stripe

header = sign_stripe(raw_body, secret, timestamp=1735689600)
verify_stripe(
    raw_body,
    header,
    [old_secret, current_secret],
    tolerance_seconds=300,
    now=1735689600,
)
```

The verifier requires exactly one `t` field, at least one `v1` field, a bounded candidate count, and a timestamp inside the configured window. Multiple `v1` values and multiple rotation secrets are supported.

### Slack

```python
from pywebhookcage import sign_slack, verify_slack

timestamp, signature = sign_slack(raw_body, secret, timestamp=1735689600)
verify_slack(raw_body, timestamp, signature, secret, now=1735689600)
```

The signed base string is the exact `v0:timestamp:raw-body` byte concatenation. Stale and future timestamps outside the tolerance are rejected before HMAC comparison.

### Standard Webhooks

```python
from pywebhookcage import sign_standard_webhooks, verify_standard_webhooks

headers = sign_standard_webhooks(raw_body, standard_secret, "msg_123", timestamp=1735689600)
verify_standard_webhooks(raw_body, headers, [old_standard_secret, standard_secret], now=1735689600)
```

Standard Webhooks secrets must use the required `whsec_` prefix followed by canonical padded base64. The decoded key must be 16 to 256 bytes. Verification requires a non-empty `webhook-id`, a valid `webhook-timestamp`, and at least one canonical `v1,<base64>` signature. Rotation and multiple signatures are supported.

## Replay protection

```python
from pywebhookcage import ReplayProtector, verify_github

replay = ReplayProtector(ttl_seconds=600, max_entries=4096)
verify_github(raw_body, header, secret, replay_protector=replay)
```

`ReplayProtector` is thread-safe, bounded, atomic, and fail-closed. The first `check_and_store` returns `True`; a live duplicate returns `False`. Expired entries are purged before every decision. When every retained entry is still live and `max_entries` has been reached, a different fresh nonce is rejected with the typed `replay_capacity` error instead of evicting a live nonce. Because duplicate detection happens before the capacity decision, a live replay remains rejected even when the cache is full.

Verification functions consume replay capacity only after cryptographic signature validation and any provider timestamp validation have passed, so unauthenticated spam cannot fill the cache. Size `max_entries` for the peak number of distinct valid events expected inside `ttl_seconds`; once that bound is reached, new valid events are rejected until entries expire or the deployment is resized. The included protector is process-local memory. Multi-process or multi-instance deployments need a shared durable atomic replay store with the same fail-closed capacity semantics. Verification functions derive replay keys with length-prefix encoding, so concatenation ambiguity cannot merge distinct events.

## SSRF-safe outbound URL validation

```python
from pywebhookcage import validate_webhook_url

result = validate_webhook_url(
    "https://hooks.example.com/incoming",
    allowed_suffixes=["example.com"],
)
print(result.url, result.addresses)
```

The validator:

- requires HTTPS unless `allow_http=True` is explicitly passed;
- rejects userinfo, fragments, whitespace, control characters, non-ASCII input, and malformed ports;
- rejects decimal, integer, octal, hexadecimal, short-form, trailing-dot, and otherwise non-canonical IP host bypasses;
- rejects loopback, private, link-local, metadata, multicast, reserved, unspecified, non-global, IPv4-mapped, 6to4, and Teredo targets;
- rejects single-label, local, internal, invalid, and metadata hostnames;
- validates exact host policy separately from dot-boundary suffix policy, preventing `evil-example.com` and `example.com.evil.net` confusion;
- resolves hostnames by default and validates every resolved address.

DNS validation is a point-in-time check. A production sender must also pin or revalidate the address at connection time so a later DNS rebinding answer cannot replace the validated answer. Pass `resolve=False` only when the caller performs that connection-time validation itself.

## Header-mapping facade

Frameworks normally provide a case-insensitive mapping. Use `verify_webhook` when the provider is selected by configuration:

```python
from pywebhookcage import verify_webhook

result = verify_webhook("github", request_headers, raw_body, [secret])
```

Supported provider names are `github`, `stripe`, `slack`, and `standard-webhooks`.

## CLI

```sh
pywebhookcage sign github --secret-file secret.txt --body-file body.bin
pywebhookcage verify github --secret-file secret.txt --body-file body.bin --signature sha256=<hex>
pywebhookcage validate-url https://hooks.example.com/incoming
python3 -m pywebhookcage --version
```

Secret input is read from files, not command arguments. `validate-url` prints the URL with any path and query replaced by `[redacted]`, because webhook URLs often carry credentials there; the library result keeps the full URL. Verification failures exit 1 with a stable error code. Input and file usage failures exit 2.

## Examples

See `examples/verify_github.py`, `examples/stripe_rotation.py`, and `examples/validate_outbound.py`.

## Security boundary

This library verifies HMACs and validates URLs. It does not replace TLS, authentication of outbound network egress, framework-specific raw-body preservation, or connection-time DNS pinning. Secrets must come from a secret manager or protected local configuration and must never be committed.

## License

MIT
