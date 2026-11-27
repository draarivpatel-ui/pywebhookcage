"""Shared error and result types for pywebhookcage."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


class WebhookCageError(Exception):
    """Exception with a stable machine-readable error code."""

    def __init__(self, code: str, message: str) -> None:
        if not isinstance(code, str) or not code:
            raise ValueError("error code must be a non-empty string")
        if not isinstance(message, str) or not message:
            raise ValueError("error message must be a non-empty string")
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return "%s: %s" % (self.code, self.message)

    def __repr__(self) -> str:
        return "WebhookCageError(code=%r, message=%r)" % (self.code, self.message)


@dataclass(frozen=True)
class VerificationResult:
    """Successful webhook verification metadata.

    The result intentionally excludes the secret and the raw request body.
    ``secret_index`` identifies which key in the rotation list matched.
    """

    provider: str
    secret_index: int
    timestamp: Optional[int] = None
    key_id: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "provider": self.provider,
            "secret_index": self.secret_index,
            "timestamp": self.timestamp,
            "key_id": self.key_id,
        }
