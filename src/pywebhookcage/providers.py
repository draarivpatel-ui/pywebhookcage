"""Provider-specific webhook signing and verification primitives."""
from __future__ import annotations

import hashlib
import hmac
import math
import time
from typing import Iterable, Mapping, Optional, Sequence, Tuple

from .encoding import (
    MAX_BODY_BYTES,
    ct_equal,
    decode_base64,
    decode_hex,
    encode_base64,
    parse_timestamp,
    require_bytes,
    secret_bytes,
)
from .errors import VerificationResult, WebhookCageError
from .replay import ReplayProtector

MAX_CANDIDATE_SIGNATURES = 16
MAX_ROTATION_KEYS = 16
MAX_WEBHOOK_ID_LENGTH = 256
MAX_SIGNATURE_HEADER_CHARS = 4096
STANDARD_SECRET_PREFIX = "whsec_"


def _bounded_body(body: object) -> bytes:
    raw = require_bytes(body)
    if len(raw) > MAX_BODY_BYTES:
        raise WebhookCageError("body_too_large", "webhook body exceeds the maximum size")
    return raw


def _finite_time(value: object, field: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise WebhookCageError("invalid_config", field + " must be numeric")
    number = float(value)
    if not math.isfinite(number):
        raise WebhookCageError("invalid_config", field + " must be finite")
    return number


def _now(now: Optional[float]) -> float:
    return _finite_time(time.time() if now is None else now, "now")


def _validate_tolerance(tolerance_seconds: object) -> int:
    if not isinstance(tolerance_seconds, int) or isinstance(tolerance_seconds, bool):
        raise WebhookCageError("invalid_config", "tolerance_seconds must be an integer")
    if tolerance_seconds < 0 or tolerance_seconds > 86400:
        raise WebhookCageError("invalid_config", "tolerance_seconds must be between 0 and 86400")
    return tolerance_seconds


def _timestamp_or_now(timestamp: Optional[int]) -> int:
    if timestamp is None:
        return int(time.time())
    return parse_timestamp(timestamp)


def _validate_window(timestamp: int, now: Optional[float], tolerance_seconds: int) -> float:
    tolerance = _validate_tolerance(tolerance_seconds)
    current = _now(now)
    difference = current - float(timestamp)
    if abs(difference) <= float(tolerance):
        return current
    if difference < 0:
        raise WebhookCageError("future_timestamp", "webhook timestamp is too far in the future")
    raise WebhookCageError("stale_timestamp", "webhook timestamp is outside the replay window")


def normalize_secret_rotation(secrets: object) -> Tuple[object, ...]:
    """Normalize one secret or a bounded rotation list."""
    if isinstance(secrets, (str, bytes, bytearray, memoryview)):
        values = [secrets]
    elif isinstance(secrets, Iterable):
        values = list(secrets)  # type: ignore[arg-type]
    else:
        raise WebhookCageError("invalid_secret", "secrets must be a secret or an iterable of secrets")
    if not values:
        raise WebhookCageError("invalid_secret", "at least one verification secret is required")
    if len(values) > MAX_ROTATION_KEYS:
        raise WebhookCageError("invalid_secret", "at most 16 rotation secrets are allowed")
    for value in values:
        secret_bytes(value)
    return tuple(values)


def _hmac_sha256(key: bytes, payload: bytes) -> bytes:
    return hmac.new(key, payload, hashlib.sha256).digest()


def _match_candidate(
    payload: bytes,
    candidates: Sequence[bytes],
    secrets: object,
    key_transform=None,
) -> Optional[int]:
    rotation = normalize_secret_rotation(secrets)
    if len(candidates) > MAX_CANDIDATE_SIGNATURES:
        raise WebhookCageError("too_many_signatures", "too many candidate signatures")
    for secret_index, secret in enumerate(rotation):
        key = key_transform(secret) if key_transform is not None else secret_bytes(secret)
        expected = _hmac_sha256(key, payload)
        for candidate in candidates:
            if ct_equal(expected, candidate):
                return secret_index
    return None


def _require_match(secret_index: Optional[int], provider: str, timestamp: Optional[int], key_id: Optional[str] = None) -> VerificationResult:
    if secret_index is None:
        raise WebhookCageError("signature_mismatch", "webhook signature did not match any configured secret")
    return VerificationResult(provider=provider, secret_index=secret_index, timestamp=timestamp, key_id=key_id)


def _consume_replay(replay_protector: object, provider: str, parts: Sequence[bytes]) -> None:
    if replay_protector is None:
        return
    digest = hashlib.sha256()
    digest.update(provider.encode("ascii"))
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    key = provider + ":" + digest.hexdigest()
    if hasattr(replay_protector, "require_fresh"):
        replay_protector.require_fresh(key)  # type: ignore[attr-defined]
        return
    if hasattr(replay_protector, "check_and_store"):
        if not replay_protector.check_and_store(key):  # type: ignore[attr-defined]
            raise WebhookCageError("replay", "webhook signature was already consumed")
        return
    raise WebhookCageError("invalid_config", "replay protector must implement require_fresh or check_and_store")


def _get_header(headers: Mapping[str, object], name: str, *, required: bool = True) -> Optional[str]:
    if not isinstance(headers, Mapping):
        raise WebhookCageError("invalid_headers", "headers must be a mapping")
    matches = []
    for key, value in headers.items():
        if not isinstance(key, str):
            raise WebhookCageError("invalid_headers", "header names must be strings")
        if key.lower() != name.lower():
            continue
        if isinstance(value, (list, tuple)):
            if len(value) != 1:
                raise WebhookCageError("invalid_headers", "header %s must have exactly one value" % name)
            value = value[0]
        if not isinstance(value, str):
            raise WebhookCageError("invalid_headers", "header %s must be text" % name)
        matches.append(value)
    if len(matches) > 1:
        raise WebhookCageError("invalid_headers", "duplicate %s header values are not allowed" % name)
    if not matches:
        if required:
            raise WebhookCageError("missing_header", "required header %s is missing" % name)
        return None
    return matches[0]


def sign_github(body: object, secret: object) -> str:
    """Return the GitHub ``X-Hub-Signature-256`` header value."""
    raw = _bounded_body(body)
    digest = _hmac_sha256(secret_bytes(secret), raw).hex()
    return "sha256=" + digest


def verify_github(
    body: object,
    signature_header: object,
    secrets: object,
    *,
    replay_protector: object = None,
) -> VerificationResult:
    """Verify a GitHub SHA-256 HMAC signature over exact raw bytes."""
    raw = _bounded_body(body)
    if not isinstance(signature_header, str) or not signature_header.startswith("sha256="):
        raise WebhookCageError("invalid_signature", "GitHub signature must start with sha256=")
    encoded = signature_header[len("sha256="):]
    candidate = decode_hex(encoded, "GitHub signature", expected_length=32)
    secret_index = _match_candidate(raw, [candidate], secrets)
    result = _require_match(secret_index, "github", None)
    _consume_replay(replay_protector, "github", [raw])
    return result


def _parse_stripe_header(header: object) -> Tuple[int, Sequence[bytes], str]:
    if not isinstance(header, str) or not header:
        raise WebhookCageError("invalid_signature", "Stripe signature header must be non-empty text")
    if len(header) > MAX_SIGNATURE_HEADER_CHARS:
        raise WebhookCageError("invalid_signature", "Stripe signature header exceeds the maximum length")
    timestamp_values = []
    signature_values = []
    for chunk in header.split(","):
        if not chunk or "=" not in chunk:
            raise WebhookCageError("invalid_signature", "Stripe signature header contains a malformed field")
        key, value = chunk.split("=", 1)
        if not key or not value or key != key.strip() or value != value.strip():
            raise WebhookCageError("invalid_signature", "Stripe signature header contains an empty field")
        if key == "t":
            timestamp_values.append(value)
        elif key == "v1":
            signature_values.append(value)
    if len(timestamp_values) != 1:
        raise WebhookCageError("invalid_timestamp", "Stripe signature header needs exactly one timestamp")
    if not signature_values:
        raise WebhookCageError("invalid_signature", "Stripe signature header needs at least one v1 value")
    if len(signature_values) > MAX_CANDIDATE_SIGNATURES:
        raise WebhookCageError("too_many_signatures", "too many Stripe v1 signatures")
    timestamp_text = timestamp_values[0]
    timestamp = parse_timestamp(timestamp_text, "Stripe timestamp")
    candidates = [decode_hex(value, "Stripe v1 signature", expected_length=32) for value in signature_values]
    return timestamp, candidates, timestamp_text


def sign_stripe(body: object, secret: object, timestamp: Optional[int] = None) -> str:
    """Return a Stripe ``Stripe-Signature`` header for ``body``."""
    raw = _bounded_body(body)
    ts = _timestamp_or_now(timestamp)
    payload = str(ts).encode("ascii") + b"." + raw
    digest = _hmac_sha256(secret_bytes(secret), payload).hex()
    return "t=%d,v1=%s" % (ts, digest)


def verify_stripe(
    body: object,
    signature_header: object,
    secrets: object,
    *,
    tolerance_seconds: int = 300,
    now: Optional[float] = None,
    replay_protector: object = None,
) -> VerificationResult:
    """Verify a Stripe signature with timestamp window and key rotation."""
    raw = _bounded_body(body)
    timestamp, candidates, timestamp_text = _parse_stripe_header(signature_header)
    _validate_window(timestamp, now, tolerance_seconds)
    payload = timestamp_text.encode("ascii") + b"." + raw
    secret_index = _match_candidate(payload, candidates, secrets)
    result = _require_match(secret_index, "stripe", timestamp)
    _consume_replay(replay_protector, "stripe", [str(timestamp).encode("ascii"), raw])
    return result


def sign_slack(body: object, secret: object, timestamp: Optional[int] = None) -> Tuple[str, str]:
    """Return ``(timestamp, signature)`` for Slack's versioned HMAC scheme."""
    raw = _bounded_body(body)
    ts = _timestamp_or_now(timestamp)
    base = b"v0:" + str(ts).encode("ascii") + b":" + raw
    digest = _hmac_sha256(secret_bytes(secret), base).hex()
    return str(ts), "v0=" + digest


def verify_slack(
    body: object,
    timestamp: object,
    signature_header: object,
    secrets: object,
    *,
    tolerance_seconds: int = 300,
    now: Optional[float] = None,
    replay_protector: object = None,
) -> VerificationResult:
    """Verify Slack's ``v0`` signature and enforce its timestamp window."""
    raw = _bounded_body(body)
    ts = parse_timestamp(timestamp, "Slack timestamp")
    _validate_window(ts, now, tolerance_seconds)
    if not isinstance(signature_header, str) or not signature_header.startswith("v0="):
        raise WebhookCageError("invalid_signature", "Slack signature must start with v0=")
    candidate = decode_hex(signature_header[len("v0="):], "Slack signature", expected_length=32)
    base = b"v0:" + str(ts).encode("ascii") + b":" + raw
    secret_index = _match_candidate(base, [candidate], secrets)
    result = _require_match(secret_index, "slack", ts)
    _consume_replay(replay_protector, "slack", [str(ts).encode("ascii"), raw])
    return result


def validate_webhook_id(webhook_id: object) -> str:
    """Validate a non-empty Standard Webhooks message id."""
    if not isinstance(webhook_id, str):
        raise WebhookCageError("invalid_webhook_id", "webhook id must be a string")
    if not webhook_id or not webhook_id.strip():
        raise WebhookCageError("invalid_webhook_id", "webhook id must be non-empty")
    if webhook_id != webhook_id.strip():
        raise WebhookCageError("invalid_webhook_id", "webhook id must not have surrounding whitespace")
    if len(webhook_id.encode("utf-8")) > MAX_WEBHOOK_ID_LENGTH:
        raise WebhookCageError("invalid_webhook_id", "webhook id exceeds the maximum length")
    for char in webhook_id:
        code = ord(char)
        if char == ".":
            raise WebhookCageError("invalid_webhook_id", "webhook id must not contain a full-stop delimiter")
        if code < 0x21 or code == 0x7F:
            raise WebhookCageError("invalid_webhook_id", "webhook id contains whitespace or a control character")
    return webhook_id


def standard_secret_bytes(secret: object) -> bytes:
    """Decode a Standard Webhooks base64 secret with its required prefix."""
    if isinstance(secret, (bytes, bytearray, memoryview)):
        try:
            text = bytes(secret).decode("ascii")
        except UnicodeDecodeError:
            raise WebhookCageError("invalid_secret", "Standard Webhooks secret must be ASCII text")
    elif isinstance(secret, str):
        text = secret
    else:
        raise WebhookCageError("invalid_secret", "Standard Webhooks secret must be text")
    if not text.startswith(STANDARD_SECRET_PREFIX):
        raise WebhookCageError("invalid_secret", "Standard Webhooks secret must use the whsec_ prefix")
    encoded = text[len(STANDARD_SECRET_PREFIX):]
    decoded = decode_base64(encoded, "Standard Webhooks secret")
    if len(decoded) < 16 or len(decoded) > 256:
        raise WebhookCageError("invalid_secret", "Standard Webhooks decoded secret length must be 16..256 bytes")
    return decoded


def _standard_payload(webhook_id: str, timestamp: int, body: bytes) -> bytes:
    return webhook_id.encode("utf-8") + b"." + str(timestamp).encode("ascii") + b"." + body


def sign_standard_webhooks(
    body: object,
    secret: object,
    webhook_id: object,
    timestamp: Optional[int] = None,
) -> dict:
    """Return the three Standard Webhooks headers for an outgoing message."""
    raw = _bounded_body(body)
    message_id = validate_webhook_id(webhook_id)
    ts = _timestamp_or_now(timestamp)
    digest = _hmac_sha256(standard_secret_bytes(secret), _standard_payload(message_id, ts, raw))
    return {
        "webhook-id": message_id,
        "webhook-timestamp": str(ts),
        "webhook-signature": "v1," + encode_base64(digest),
    }


def _parse_standard_signature_header(header: object) -> Sequence[bytes]:
    if not isinstance(header, str) or not header:
        raise WebhookCageError("invalid_signature", "webhook-signature must be non-empty text")
    if len(header) > MAX_SIGNATURE_HEADER_CHARS:
        raise WebhookCageError("invalid_signature", "webhook-signature exceeds the maximum length")
    chunks = header.split(" ")
    if any(not chunk for chunk in chunks):
        raise WebhookCageError("invalid_signature", "webhook-signature contains malformed spacing")
    candidates = []
    for chunk in chunks:
        if "," not in chunk:
            raise WebhookCageError("invalid_signature", "webhook-signature entry is missing a version separator")
        version, encoded = chunk.split(",", 1)
        if version != "v1":
            continue
        candidates.append(decode_base64(encoded, "webhook-signature", expected_length=32))
    if not candidates:
        raise WebhookCageError("invalid_signature", "webhook-signature contains no v1 candidate")
    if len(candidates) > MAX_CANDIDATE_SIGNATURES:
        raise WebhookCageError("too_many_signatures", "too many Standard Webhooks signatures")
    return candidates


def verify_standard_webhooks(
    body: object,
    headers: Mapping[str, object],
    secrets: object,
    *,
    tolerance_seconds: int = 300,
    now: Optional[float] = None,
    replay_protector: object = None,
) -> VerificationResult:
    """Verify Standard Webhooks headers with key rotation and non-empty ids."""
    raw = _bounded_body(body)
    message_id = validate_webhook_id(_get_header(headers, "webhook-id"))
    timestamp = parse_timestamp(_get_header(headers, "webhook-timestamp"), "webhook-timestamp")
    signature_header = _get_header(headers, "webhook-signature")
    candidates = _parse_standard_signature_header(signature_header)
    _validate_window(timestamp, now, tolerance_seconds)
    payload = _standard_payload(message_id, timestamp, raw)
    secret_index = _match_candidate(payload, candidates, secrets, key_transform=standard_secret_bytes)
    result = _require_match(secret_index, "standard-webhooks", timestamp, key_id=message_id)
    _consume_replay(
        replay_protector,
        "standard-webhooks",
        [message_id.encode("utf-8"), str(timestamp).encode("ascii"), raw],
    )
    return result


def verify_github_headers(body: object, headers: Mapping[str, object], secrets: object, **options) -> VerificationResult:
    """Verify GitHub using a case-insensitive header mapping."""
    return verify_github(body, _get_header(headers, "x-hub-signature-256"), secrets, **options)


def verify_stripe_headers(body: object, headers: Mapping[str, object], secrets: object, **options) -> VerificationResult:
    """Verify Stripe using a case-insensitive header mapping."""
    return verify_stripe(body, _get_header(headers, "stripe-signature"), secrets, **options)


def verify_slack_headers(body: object, headers: Mapping[str, object], secrets: object, **options) -> VerificationResult:
    """Verify Slack using a case-insensitive header mapping."""
    return verify_slack(
        body,
        _get_header(headers, "x-slack-request-timestamp"),
        _get_header(headers, "x-slack-signature"),
        secrets,
        **options,
    )
