#!/usr/bin/env python3
"""Validate outbound webhook URLs without network access in the example."""

from pywebhookcage import WebhookCageError, validate_webhook_url


def main() -> int:
    allowed = validate_webhook_url(
        "https://hooks.example.com/incoming",
        allowed_suffixes=["example.com"],
        resolve=False,
    )
    print("allowed", allowed.host, allowed.port)
    try:
        validate_webhook_url("http://127.0.0.1/hook", allow_http=True, resolve=False)
    except WebhookCageError as exc:
        print("blocked", exc.code)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
