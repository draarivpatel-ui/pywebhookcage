"""Strict encodings, byte handling, and constant-time helpers."""
from __future__ import annotations

import base64
import binascii
import hmac
import re
from typing import Union

from .errors import WebhookCageError

BytesLike = Union[bytes, bytearray, memoryview]

_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_B64_RE = re.compile(r"\A[A-Za-z0-9+/]*(?:==|=)?\Z")
MAX_SECRET_BYTES = 4096
MAX_BODY_BYTES = 1024 * 1024


def require_bytes(value: object, field: str = "body") -> bytes:
    """Return exact bytes or reject text and deserialized objects.

    Webhook signatures are computed over the bytes that arrived on the wire.
    Accepting ``str`` here would hide an encoding step and has historically
    caused verification mismatches and security bugs, so text input is rejected.
    """
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise WebhookCageError(
        "invalid_body",
        "%s must be bytes, bytearray, or memoryview, not %s" % (field, type(value).__name__),
    )


def secret_bytes(secret: object, field: str = "secret") -> bytes:
    """Normalize a non-empty text or byte secret without weakening it."""
    if isinstance(secret, str):
        if not secret or not secret.strip():
            raise WebhookCageError("invalid_secret", "%s must be a non-empty string" % field)
        raw = secret.encode("utf-8")
    elif isinstance(secret, (bytes, bytearray, memoryview)):
        raw = bytes(secret)
        if not raw:
            raise WebhookCageError("invalid_secret", "%s must be non-empty bytes" % field)
    else:
        raise WebhookCageError("invalid_secret", "%s must be str or bytes-like" % field)
    if len(raw) > MAX_SECRET_BYTES:
        raise WebhookCageError("invalid_secret", "%s exceeds the maximum length" % field)
    return raw


def ct_equal(left: bytes, right: bytes) -> bool:
    """Compare equal-length byte strings using ``hmac.compare_digest``."""
    if not isinstance(left, bytes) or not isinstance(right, bytes):
        return False
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


def decode_hex(value: object, field: str = "signature", expected_length: int = None) -> bytes:
    """Decode strict even-length hexadecimal with no prefix or whitespace."""
    if not isinstance(value, str) or not value:
        raise WebhookCageError("invalid_encoding", "%s must be non-empty hexadecimal text" % field)
    if len(value) % 2:
        raise WebhookCageError("invalid_encoding", "%s must have an even number of hex digits" % field)
    if expected_length is not None and len(value) != expected_length * 2:
        raise WebhookCageError(
            "invalid_encoding",
            "%s must decode to exactly %d bytes" % (field, expected_length),
        )
    if not _HEX_RE.match(value):
        raise WebhookCageError("invalid_encoding", "%s contains non-hexadecimal characters" % field)
    try:
        decoded = bytes.fromhex(value)
    except ValueError:
        raise WebhookCageError("invalid_encoding", "%s is malformed hexadecimal" % field)
    if expected_length is not None and len(decoded) != expected_length:
        raise WebhookCageError(
            "invalid_encoding",
            "%s must decode to exactly %d bytes" % (field, expected_length),
        )
    return decoded


def encode_hex(value: bytes) -> str:
    """Encode bytes as lowercase hexadecimal."""
    if not isinstance(value, bytes):
        raise WebhookCageError("invalid_input", "hex input must be bytes")
    return value.hex()


def decode_base64(value: object, field: str = "signature", expected_length: int = None) -> bytes:
    """Decode canonical padded RFC 4648 base64.

    URL-safe alphabets, whitespace, missing padding, excess padding, and
    non-zero slack bits are rejected. Re-encoding the decoded bytes is the
    canonical-form check.
    """
    if not isinstance(value, str) or not value:
        raise WebhookCageError("invalid_encoding", "%s must be non-empty base64 text" % field)
    if expected_length is not None and len(value) != ((expected_length + 2) // 3) * 4:
        raise WebhookCageError(
            "invalid_encoding",
            "%s must decode to exactly %d bytes" % (field, expected_length),
        )
    if not value.isascii() or not _B64_RE.match(value):
        raise WebhookCageError("invalid_encoding", "%s contains non-canonical base64 characters" % field)
    if len(value) % 4 != 0:
        raise WebhookCageError("invalid_encoding", "%s has invalid base64 padding" % field)
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        raise WebhookCageError("invalid_encoding", "%s is malformed base64" % field)
    if base64.b64encode(decoded).decode("ascii") != value:
        raise WebhookCageError("invalid_encoding", "%s has non-canonical base64 padding bits" % field)
    if expected_length is not None and len(decoded) != expected_length:
        raise WebhookCageError(
            "invalid_encoding",
            "%s must decode to exactly %d bytes" % (field, expected_length),
        )
    return decoded


def encode_base64(value: bytes) -> str:
    """Encode bytes as canonical padded base64."""
    if not isinstance(value, bytes):
        raise WebhookCageError("invalid_input", "base64 input must be bytes")
    return base64.b64encode(value).decode("ascii")


def parse_timestamp(value: object, field: str = "timestamp") -> int:
    """Parse a strict ASCII decimal Unix timestamp bounded to signed int64."""
    if isinstance(value, int) and not isinstance(value, bool):
        parsed = value
    elif isinstance(value, str):
        if not value or not value.isascii() or not value.isdecimal() or len(value) > 19:
            raise WebhookCageError("invalid_timestamp", "%s must be a canonical ASCII decimal integer" % field)
        parsed = int(value)
    else:
        raise WebhookCageError("invalid_timestamp", "%s must be an integer or decimal text" % field)
    if parsed < 0 or parsed > 2 ** 63 - 1:
        raise WebhookCageError("invalid_timestamp", "%s is outside the signed int64 range" % field)
    return parsed


def timestamp_within_window(timestamp: int, now: float, tolerance_seconds: int) -> bool:
    """Return whether a timestamp is inside the accepted skew window."""
    return abs(float(now) - float(timestamp)) <= float(tolerance_seconds)
