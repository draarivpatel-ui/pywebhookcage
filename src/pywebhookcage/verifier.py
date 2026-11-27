"""Small provider-dispatch facade for pywebhookcage."""
from __future__ import annotations

from typing import Mapping, Optional

from .errors import VerificationResult, WebhookCageError
from .providers import (
    sign_github,
    sign_slack,
    sign_standard_webhooks,
    sign_stripe,
    verify_github_headers,
    verify_slack_headers,
    verify_standard_webhooks,
    verify_stripe_headers,
)

_PROVIDER_ALIASES = {
    "github": "github",
    "stripe": "stripe",
    "slack": "slack",
    "standard": "standard-webhooks",
    "standard-webhooks": "standard-webhooks",
    "standardwebhooks": "standard-webhooks",
    "webhooks": "standard-webhooks",
}


def normalize_provider(provider: object) -> str:
    """Return a canonical provider name or raise a configuration error."""
    if not isinstance(provider, str):
        raise WebhookCageError("invalid_provider", "provider must be a string")
    key = provider.strip().lower()
    if key not in _PROVIDER_ALIASES:
        raise WebhookCageError("invalid_provider", "provider must be github, stripe, slack, or standard-webhooks")
    return _PROVIDER_ALIASES[key]


def sign_webhook(
    provider: object,
    body: object,
    secret: object,
    *,
    timestamp: Optional[int] = None,
    webhook_id: Optional[str] = None,
):
    """Sign using a supported provider and return its header representation."""
    canonical = normalize_provider(provider)
    if canonical == "github":
        return sign_github(body, secret)
    if canonical == "stripe":
        return sign_stripe(body, secret, timestamp=timestamp)
    if canonical == "slack":
        ts, signature = sign_slack(body, secret, timestamp=timestamp)
        return {"x-slack-request-timestamp": ts, "x-slack-signature": signature}
    if webhook_id is None:
        raise WebhookCageError("invalid_webhook_id", "webhook_id is required for standard-webhooks")
    return sign_standard_webhooks(body, secret, webhook_id, timestamp=timestamp)


def verify_webhook(
    provider: object,
    headers: Mapping[str, object],
    body: object,
    secrets: object,
    **options,
) -> VerificationResult:
    """Verify a supported provider from a case-insensitive header mapping."""
    canonical = normalize_provider(provider)
    if canonical == "github":
        return verify_github_headers(body, headers, secrets, **options)
    if canonical == "stripe":
        return verify_stripe_headers(body, headers, secrets, **options)
    if canonical == "slack":
        return verify_slack_headers(body, headers, secrets, **options)
    return verify_standard_webhooks(body, headers, secrets, **options)
