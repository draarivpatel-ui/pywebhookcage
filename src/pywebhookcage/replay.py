"""Bounded fail-closed nonce replay protection with TTL."""
from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from typing import Callable, Optional

from .errors import WebhookCageError

MAX_NONCE_BYTES = 1024
MAX_REPLAY_ENTRIES = 1000000


def _finite_number(value: object, field: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise WebhookCageError("invalid_config", "%s must be numeric" % field)
    number = float(value)
    if not math.isfinite(number):
        raise WebhookCageError("invalid_config", "%s must be finite" % field)
    return number


def normalize_nonce(key: object) -> bytes:
    """Normalize a replay nonce to bounded bytes."""
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray, memoryview)):
        raw = bytes(key)
    else:
        raise WebhookCageError("invalid_nonce", "replay nonce must be str or bytes-like")
    if not raw:
        raise WebhookCageError("invalid_nonce", "replay nonce must be non-empty")
    if len(raw) > MAX_NONCE_BYTES:
        raise WebhookCageError("invalid_nonce", "replay nonce exceeds the maximum length")
    return raw


class ReplayProtector:
    """Thread-safe bounded replay window.

    ``check_and_store`` is atomic under an internal re-entrant lock. It returns
    ``True`` the first time a nonce is seen and ``False`` for a live duplicate.
    Expired entries are purged before every decision. When every retained entry
    is live and the hard cap is reached, a fresh nonce fails closed with a
    ``replay_capacity`` error instead of evicting a live nonce.
    """

    def __init__(
        self,
        ttl_seconds: float = 600.0,
        max_entries: int = 4096,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        ttl = _finite_number(ttl_seconds, "ttl_seconds")
        if ttl <= 0 or ttl > 86400.0:
            raise WebhookCageError("invalid_config", "ttl_seconds must be in the range (0, 86400]")
        if not isinstance(max_entries, int) or isinstance(max_entries, bool):
            raise WebhookCageError("invalid_config", "max_entries must be an integer")
        if max_entries < 1 or max_entries > MAX_REPLAY_ENTRIES:
            raise WebhookCageError("invalid_config", "max_entries must be between 1 and 1000000")
        if clock is not None and not callable(clock):
            raise WebhookCageError("invalid_config", "clock must be callable")
        self.ttl_seconds = ttl
        self.max_entries = max_entries
        self._clock = clock if clock is not None else time.time
        self._entries = OrderedDict()
        self._lock = threading.RLock()

    def _now(self, now: Optional[float]) -> float:
        if now is not None:
            return _finite_number(now, "now")
        return _finite_number(self._clock(), "clock value")

    def _purge_locked(self, current: float) -> int:
        expired = [key for key, expires in self._entries.items() if expires <= current]
        for key in expired:
            self._entries.pop(key, None)
        return len(expired)

    def purge_expired(self, now: Optional[float] = None) -> int:
        """Remove expired entries and return how many were removed."""
        current = self._now(now)
        with self._lock:
            return self._purge_locked(current)

    def check_and_store(self, key: object, now: Optional[float] = None) -> bool:
        """Atomically check and consume a nonce.

        Returns ``True`` when the nonce is fresh. Returns ``False`` when the
        same nonce is still inside its replay window. Raises a
        ``replay_capacity`` error when all retained entries are live and the
        cache has no room for a different fresh nonce.
        """
        nonce = normalize_nonce(key)
        current = self._now(now)
        with self._lock:
            self._purge_locked(current)
            if nonce in self._entries:
                return False
            if len(self._entries) >= self.max_entries:
                raise WebhookCageError(
                    "replay_capacity",
                    "replay cache is at capacity with unexpired entries; rejecting fresh nonce fail-closed",
                )
            self._entries[nonce] = current + self.ttl_seconds
            return True

    def require_fresh(self, key: object, now: Optional[float] = None) -> None:
        """Consume a nonce or raise a typed ``WebhookCageError``.

        Live duplicates raise code ``replay``. A full cache of unexpired entries
        raises code ``replay_capacity`` before a different fresh nonce is stored.
        """
        if not self.check_and_store(key, now=now):
            raise WebhookCageError("replay", "webhook nonce or signature was already consumed")

    def seen(self, key: object, now: Optional[float] = None) -> bool:
        """Return whether a nonce is currently live without consuming it."""
        nonce = normalize_nonce(key)
        current = self._now(now)
        with self._lock:
            self._purge_locked(current)
            return nonce in self._entries

    def clear(self) -> None:
        """Remove every nonce. Intended for tests and controlled rotation."""
        with self._lock:
            self._entries.clear()

    def __contains__(self, key: object) -> bool:
        try:
            return self.seen(key)
        except WebhookCageError:
            return False

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class NullReplayProtector:
    """Replay protector interface that records nonces without rejecting them."""

    def __init__(self) -> None:
        self.keys = []

    def require_fresh(self, key: object, now: Optional[float] = None) -> None:
        self.keys.append(normalize_nonce(key))

    def check_and_store(self, key: object, now: Optional[float] = None) -> bool:
        self.keys.append(normalize_nonce(key))
        return True

    def purge_expired(self, now: Optional[float] = None) -> int:
        return 0

    def __len__(self) -> int:
        return len(self.keys)
