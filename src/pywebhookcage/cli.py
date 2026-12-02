"""Command line interface for pywebhookcage."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import __version__
from .encoding import MAX_BODY_BYTES
from .errors import WebhookCageError
from .providers import (
    sign_github,
    sign_slack,
    sign_standard_webhooks,
    sign_stripe,
    verify_github,
    verify_slack,
    verify_standard_webhooks,
    verify_stripe,
)
from .ssrf import validate_webhook_url
from .verifier import normalize_provider


def _read_body(path_text: str) -> bytes:
    if path_text == "-":
        data = sys.stdin.buffer.read(MAX_BODY_BYTES + 1)
    else:
        with Path(path_text).open("rb") as handle:
            data = handle.read(MAX_BODY_BYTES + 1)
    if len(data) > MAX_BODY_BYTES:
        raise WebhookCageError("body_too_large", "webhook body exceeds the maximum size")
    return data


def _read_secret(path_text: str) -> bytes:
    data = Path(path_text).read_bytes()
    return data.rstrip(b"\r\n")


def _secrets(paths) -> list:
    return [_read_secret(path) for path in paths]


def _json_print(value) -> None:
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))


def _cmd_sign(args) -> int:
    provider = normalize_provider(args.provider)
    body = _read_body(args.body_file)
    secret = _read_secret(args.secret_file)
    if provider == "github":
        print(sign_github(body, secret))
    elif provider == "stripe":
        print(sign_stripe(body, secret, timestamp=args.timestamp))
    elif provider == "slack":
        timestamp, signature = sign_slack(body, secret, timestamp=args.timestamp)
        _json_print({"timestamp": timestamp, "signature": signature})
    else:
        if not args.webhook_id:
            raise WebhookCageError("invalid_webhook_id", "--webhook-id is required for standard-webhooks")
        _json_print(sign_standard_webhooks(body, secret, args.webhook_id, timestamp=args.timestamp))
    return 0


def _cmd_verify(args) -> int:
    provider = normalize_provider(args.provider)
    body = _read_body(args.body_file)
    secrets = _secrets(args.secret_file)
    if provider == "github":
        result = verify_github(body, args.signature, secrets)
    elif provider == "stripe":
        result = verify_stripe(body, args.signature, secrets, tolerance_seconds=args.tolerance)
    elif provider == "slack":
        if args.timestamp is None:
            raise WebhookCageError("invalid_timestamp", "--timestamp is required for slack verification")
        result = verify_slack(body, args.timestamp, args.signature, secrets, tolerance_seconds=args.tolerance)
    else:
        if args.timestamp is None or not args.webhook_id:
            raise WebhookCageError("invalid_input", "--timestamp and --webhook-id are required for standard-webhooks")
        headers = {
            "webhook-id": args.webhook_id,
            "webhook-timestamp": str(args.timestamp),
            "webhook-signature": args.signature,
        }
        result = verify_standard_webhooks(body, headers, secrets, tolerance_seconds=args.tolerance)
    _json_print({"ok": True, "result": result.as_dict()})
    return 0


def _cmd_validate_url(args) -> int:
    result = validate_webhook_url(
        args.url,
        allow_http=args.allow_http,
        allowed_hosts=args.allowed_host,
        allowed_suffixes=args.allowed_suffix,
        resolve=not args.no_resolve,
    )
    _json_print({"ok": True, "result": _redacted_url_result(result.as_dict())})
    return 0


def _redacted_url_result(data: dict) -> dict:
    """Hide the path and query on the CLI: capability URLs carry credentials there."""
    split = urlsplit(data["url"])
    path = split.path if split.path in ("", "/") else "/[redacted]"
    query = "[redacted]" if split.query else ""
    data["url"] = urlunsplit((split.scheme, split.netloc, path or "/", query, ""))
    return data


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pywebhookcage",
        description="Strict webhook HMAC verification, signing, replay defense, and outbound URL validation.",
    )
    parser.add_argument("--version", action="version", version="pywebhookcage " + __version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    sign = subparsers.add_parser("sign", help="sign a raw request body")
    sign.add_argument("provider", choices=["github", "stripe", "slack", "standard-webhooks", "standard"])
    sign.add_argument("--secret-file", required=True, help="file containing the signing secret")
    sign.add_argument("--body-file", default="-", help="raw body file, or '-' for stdin")
    sign.add_argument("--timestamp", type=int, default=None, help="fixed Unix timestamp")
    sign.add_argument("--webhook-id", default=None, help="Standard Webhooks message id")
    sign.set_defaults(func=_cmd_sign)

    verify = subparsers.add_parser("verify", help="verify a raw request body")
    verify.add_argument("provider", choices=["github", "stripe", "slack", "standard-webhooks", "standard"])
    verify.add_argument("--secret-file", required=True, action="append", help="verification secret file; repeat for rotation")
    verify.add_argument("--body-file", default="-", help="raw body file, or '-' for stdin")
    verify.add_argument("--signature", required=True, help="provider signature header value")
    verify.add_argument("--timestamp", type=int, default=None, help="provider timestamp when required")
    verify.add_argument("--webhook-id", default=None, help="Standard Webhooks message id")
    verify.add_argument("--tolerance", type=int, default=300, help="timestamp tolerance in seconds")
    verify.set_defaults(func=_cmd_verify)

    validate = subparsers.add_parser("validate-url", help="validate an outbound webhook URL")
    validate.add_argument("url")
    validate.add_argument("--allow-http", action="store_true", help="allow plain HTTP explicitly")
    validate.add_argument("--no-resolve", action="store_true", help="skip DNS resolution validation")
    validate.add_argument("--allowed-host", action="append", default=[], help="exact allowed host; repeatable")
    validate.add_argument("--allowed-suffix", action="append", default=[], help="dot-boundary allowed host suffix; repeatable")
    validate.set_defaults(func=_cmd_validate_url)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except WebhookCageError as exc:
        print("error: " + exc.code, file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as exc:
        print("error: input", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
