"""Zero-dependency webhook signature verification and outbound URL validation."""

from .encoding import (
    MAX_BODY_BYTES,
    ct_equal,
    decode_base64,
    decode_hex,
    encode_base64,
    encode_hex,
    parse_timestamp,
    require_bytes,
    secret_bytes,
)
from .errors import VerificationResult, WebhookCageError
from .providers import (
    sign_github,
    sign_slack,
    sign_standard_webhooks,
    sign_stripe,
    standard_secret_bytes,
    validate_webhook_id,
    verify_github,
    verify_github_headers,
    verify_slack,
    verify_slack_headers,
    verify_standard_webhooks,
    verify_stripe,
    verify_stripe_headers,
)
from .replay import NullReplayProtector, ReplayProtector, normalize_nonce
from .ssrf import URLValidationResult, validate_ip_address, validate_webhook_url
from .verifier import normalize_provider, sign_webhook, verify_webhook

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "WebhookCageError",
    "VerificationResult",
    "MAX_BODY_BYTES",
    "ct_equal",
    "decode_base64",
    "decode_hex",
    "encode_base64",
    "encode_hex",
    "parse_timestamp",
    "require_bytes",
    "secret_bytes",
    "sign_github",
    "sign_slack",
    "sign_standard_webhooks",
    "sign_stripe",
    "standard_secret_bytes",
    "validate_webhook_id",
    "verify_github",
    "verify_github_headers",
    "verify_slack",
    "verify_slack_headers",
    "verify_standard_webhooks",
    "verify_stripe",
    "verify_stripe_headers",
    "ReplayProtector",
    "NullReplayProtector",
    "normalize_nonce",
    "URLValidationResult",
    "validate_ip_address",
    "validate_webhook_url",
    "normalize_provider",
    "sign_webhook",
    "verify_webhook",
]
