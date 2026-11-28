"""Generated replay-window, nonce, capacity, and concurrency tests."""
from __future__ import annotations

import threading
import unittest

from pywebhookcage import NullReplayProtector, ReplayProtector, normalize_nonce

from helpers import add_generated_test, expect_error


class TestReplayMatrix(unittest.TestCase):
    pass


class TestReplayBehavior(unittest.TestCase):
    def test_first_use_is_fresh_and_second_is_duplicate(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=4)
        self.assertTrue(replay.check_and_store("nonce", now=1000))
        self.assertFalse(replay.check_and_store("nonce", now=1001))

    def test_require_fresh_raises_stable_replay_code(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=4)
        replay.require_fresh("nonce", now=1000)
        expect_error(self, lambda: replay.require_fresh("nonce", now=1001), "replay")

    def test_expired_nonce_can_be_reused(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=4)
        replay.require_fresh("nonce", now=1000)
        self.assertTrue(replay.check_and_store("nonce", now=1011))

    def test_boundary_expiry_is_expired(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=4)
        replay.require_fresh("nonce", now=1000)
        self.assertTrue(replay.check_and_store("nonce", now=1010))

    def test_len_and_seen(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=4, clock=lambda: 1001.0)
        replay.require_fresh("a", now=1000)
        self.assertEqual(len(replay), 1)
        self.assertTrue(replay.seen("a", now=1001))
        self.assertIn("a", replay)
        self.assertFalse(replay.seen("b", now=1001))

    def test_purge_expired_returns_count(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=4)
        replay.require_fresh("a", now=1000)
        replay.require_fresh("b", now=1000)
        self.assertEqual(replay.purge_expired(now=1011), 2)
        self.assertEqual(len(replay), 0)

    def test_clear(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=4)
        replay.require_fresh("a", now=1000)
        replay.clear()
        self.assertEqual(len(replay), 0)
        self.assertTrue(replay.check_and_store("a", now=1000))

    def test_null_protector_records_without_rejection(self):
        replay = NullReplayProtector()
        replay.require_fresh("same")
        replay.require_fresh("same")
        self.assertEqual(len(replay), 2)
        self.assertTrue(replay.check_and_store("same"))
        self.assertEqual(replay.purge_expired(), 0)

    def test_concurrent_check_and_store_admits_one_winner(self):
        replay = ReplayProtector(ttl_seconds=60, max_entries=128)
        outcomes = []
        lock = threading.Lock()

        def worker():
            outcome = replay.check_and_store("contended", now=1000)
            with lock:
                outcomes.append(outcome)

        threads = [threading.Thread(target=worker) for _ in range(24)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(outcomes.count(True), 1)
        self.assertEqual(outcomes.count(False), 23)


def _make_nonce_roundtrip(index):
    def test(self):
        nonce = "nonce-%02d" % index
        replay = ReplayProtector(ttl_seconds=30, max_entries=8)
        self.assertTrue(replay.check_and_store(nonce, now=1000 + index))
        self.assertFalse(replay.check_and_store(nonce, now=1001 + index))
        self.assertTrue(replay.check_and_store(nonce, now=1031 + index))
    return test


for index in range(40):
    add_generated_test(TestReplayMatrix, "test_nonce_roundtrip_%02d" % index, _make_nonce_roundtrip(index))


def _make_bytes_nonce(index):
    def test(self):
        nonce = bytes([index % 256]) + b"-nonce"
        replay = ReplayProtector(ttl_seconds=20, max_entries=8)
        self.assertTrue(replay.check_and_store(nonce, now=500))
        self.assertFalse(replay.check_and_store(bytearray(nonce), now=501))
        self.assertFalse(replay.check_and_store(memoryview(nonce), now=501))
        self.assertTrue(replay.seen(nonce, now=502))
    return test


for index in range(24):
    add_generated_test(TestReplayMatrix, "test_bytes_nonce_%02d" % index, _make_bytes_nonce(index))


def _make_capacity_test(capacity):
    def test(self):
        replay = ReplayProtector(ttl_seconds=100, max_entries=capacity)
        for index in range(capacity):
            self.assertTrue(replay.check_and_store("nonce-%d" % index, now=1000))
        self.assertEqual(len(replay), capacity)
        expect_error(self, lambda: replay.check_and_store("overflow", now=1001), "replay_capacity")
        self.assertEqual(len(replay), capacity)
        self.assertTrue(replay.seen("nonce-0", now=1001))
        if capacity > 1:
            self.assertTrue(replay.seen("nonce-1", now=1001))
        self.assertFalse(replay.seen("overflow", now=1001))
    return test


for capacity in range(1, 25):
    add_generated_test(TestReplayMatrix, "test_capacity_%02d" % capacity, _make_capacity_test(capacity))


def _make_ttl_test(ttl):
    def test(self):
        replay = ReplayProtector(ttl_seconds=ttl, max_entries=4)
        replay.require_fresh("ttl", now=1000)
        self.assertFalse(replay.check_and_store("ttl", now=1000 + ttl - 0.5))
        self.assertTrue(replay.check_and_store("ttl", now=1000 + ttl))
    return test


for ttl in [0.1, 0.5, 1, 2, 5, 10, 30, 60, 300, 600, 3600, 86400]:
    add_generated_test(TestReplayMatrix, "test_ttl_%s" % str(ttl).replace(".", "_"), _make_ttl_test(ttl))


INVALID_CONFIGS = [
    (0, 10), (-1, 10), (86401, 10), (float("nan"), 10), (float("inf"), 10),
    ("10", 10), (None, 10), (True, 10), (10, 0), (10, -1), (10, 1000001),
    (10, 1.5), (10, "10"), (10, None), (10, True),
]

for index, (ttl, capacity) in enumerate(INVALID_CONFIGS):
    def make_invalid_config(ttl, capacity):
        def test(self):
            expect_error(self, lambda: ReplayProtector(ttl_seconds=ttl, max_entries=capacity), "invalid_config")
        return test
    add_generated_test(TestReplayMatrix, "test_invalid_config_%02d" % index, make_invalid_config(ttl, capacity))


INVALID_NONCES = [
    "", b"", bytearray(), memoryview(b""), None, 0, 1, True, False, [], {},
    object(), 1.5, "x" * 1025, b"x" * 1025,
]

for index, nonce in enumerate(INVALID_NONCES):
    def make_invalid_nonce(nonce):
        def test(self):
            expect_error(self, lambda: normalize_nonce(nonce), "invalid_nonce")
        return test
    add_generated_test(TestReplayMatrix, "test_invalid_nonce_%02d" % index, make_invalid_nonce(nonce))


def _make_nonce_normalization(value, expected):
    def test(self):
        self.assertEqual(normalize_nonce(value), expected)
    return test


NORMALIZATION_CASES = [
    ("abc", b"abc"),
    (b"abc", b"abc"),
    (bytearray(b"abc"), b"abc"),
    (memoryview(b"abc"), b"abc"),
    ("café", "café".encode("utf-8")),
    ("x" * 1024, b"x" * 1024),
]

for index, (value, expected) in enumerate(NORMALIZATION_CASES):
    add_generated_test(TestReplayMatrix, "test_nonce_normalization_%02d" % index, _make_nonce_normalization(value, expected))


if __name__ == "__main__":
    unittest.main()
