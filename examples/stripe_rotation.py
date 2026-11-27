#!/usr/bin/env python3
"""Verify a Stripe-style signature while rotating signing keys."""

from pywebhookcage import sign_stripe, verify_stripe


def main() -> int:
    body = b'{"type":"invoice.paid","livemode":false}'
    old_secret = b"example-old-signing-secret"
    current_secret = b"example-current-signing-secret"
    timestamp = 1735689600
    header = sign_stripe(body, current_secret, timestamp=timestamp)
    result = verify_stripe(
        body,
        header,
        [old_secret, current_secret],
        tolerance_seconds=300,
        now=float(timestamp),
    )
    print("verified", result.provider, "rotation index", result.secret_index)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
