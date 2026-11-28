"""Batch 7 regressions for fail-closed bounded replay protection."""
from __future__ import annotations

import unittest

from pywebhookcage import ReplayProtector, sign_stripe, verify_stripe

from helpers import expect_error


class TestBatch7ReplayFailClosed(unittest.TestCase):
    def test_live_nonce_is_retained_under_full_cache_pressure(self):
        replay = ReplayProtector(ttl_seconds=600, max_entries=1)
        self.assertTrue(replay.check_and_store("first", now=1000))
        expect_error(self, lambda: replay.check_and_store("second", now=1001), "replay_capacity")
        self.assertFalse(replay.check_and_store("first", now=1002))
        self.assertTrue(replay.seen("first", now=1002))
        self.assertFalse(replay.seen("second", now=1002))
        self.assertEqual(len(replay), 1)

    def test_new_key_at_full_unexpired_capacity_fails_closed(self):
        replay = ReplayProtector(ttl_seconds=600, max_entries=2)
        self.assertTrue(replay.check_and_store("one", now=1000))
        self.assertTrue(replay.check_and_store("two", now=1000))
        exc = expect_error(self, lambda: replay.check_and_store("three", now=1001), "replay_capacity")
        self.assertIn("capacity", exc.message)
        self.assertEqual(len(replay), 2)
        self.assertTrue(replay.seen("one", now=1001))
        self.assertTrue(replay.seen("two", now=1001))
        self.assertFalse(replay.seen("three", now=1001))

    def test_expired_entries_are_pruned_to_free_capacity(self):
        replay = ReplayProtector(ttl_seconds=10, max_entries=1)
        self.assertTrue(replay.check_and_store("expiring", now=1000))
        self.assertTrue(replay.check_and_store("replacement", now=1010))
        self.assertFalse(replay.seen("expiring", now=1010))
        self.assertTrue(replay.seen("replacement", now=1010))

    def test_invalid_signature_spam_does_not_consume_replay_capacity(self):
        body = b'{"type":"batch7"}'
        secret = b"batch7-signing-secret"
        replay = ReplayProtector(ttl_seconds=600, max_entries=1)
        bad_header = "t=1000,v1=" + "aa" * 32
        for _ in range(8):
            expect_error(
                self,
                lambda: verify_stripe(body, bad_header, secret, now=1000, replay_protector=replay),
                "signature_mismatch",
            )
        self.assertEqual(len(replay), 0)
        good_header = sign_stripe(body, secret, timestamp=1000)
        result = verify_stripe(body, good_header, secret, now=1000, replay_protector=replay)
        self.assertEqual(result.provider, "stripe")
        self.assertEqual(len(replay), 1)

    def test_valid_distinct_event_at_full_capacity_fails_closed_in_provider(self):
        secret = b"batch7-capacity-secret"
        replay = ReplayProtector(ttl_seconds=600, max_entries=1)
        first_body = b'{"event":"first"}'
        second_body = b'{"event":"second"}'
        first_header = sign_stripe(first_body, secret, timestamp=1000)
        second_header = sign_stripe(second_body, secret, timestamp=1000)
        verify_stripe(first_body, first_header, secret, now=1000, replay_protector=replay)
        expect_error(
            self,
            lambda: verify_stripe(second_body, second_header, secret, now=1001, replay_protector=replay),
            "replay_capacity",
        )
        expect_error(
            self,
            lambda: verify_stripe(first_body, first_header, secret, now=1002, replay_protector=replay),
            "replay",
        )
        self.assertEqual(len(replay), 1)


if __name__ == "__main__":
    unittest.main()
