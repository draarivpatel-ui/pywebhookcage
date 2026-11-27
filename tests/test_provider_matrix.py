"""Generated provider signing, verification, rotation, and adversarial tests."""
from __future__ import annotations

import base64
import unittest

from pywebhookcage import (
    MAX_BODY_BYTES,
    ReplayProtector,
    sign_github,
    sign_slack,
    sign_standard_webhooks,
    sign_stripe,
    sign_webhook,
    standard_secret_bytes,
    validate_webhook_id,
    verify_github,
    verify_github_headers,
    verify_slack,
    verify_slack_headers,
    verify_standard_webhooks,
    verify_stripe,
    verify_stripe_headers,
    verify_webhook,
)

from helpers import add_generated_test, expect_error, synthetic_standard_secret


class TestProviderMatrix(unittest.TestCase):
    pass


def _secret(index):
    return ("signing-secret-%02d" % index).encode("utf-8")


def _tamper_hex(hex_text):
    return hex_text[:-1] + ("0" if hex_text[-1] != "0" else "1")


GITHUB_BODIES = [
    b"{}",
    b'{"action":"opened"}',
    b"null",
    b"[]",
    b"\x00\x01\x02",
    b"a" * 1000,
    b'{"unicode":"caf\xc3\xa9"}',
    b"line1\nline2\n",
    b"spaces   and\ttabs",
    b"%s" % bytes(range(1, 32)),
    b'{"nested":{"array":[1,2,3]}}',
    b"",
]


def _make_github_roundtrip(body, secret_index):
    def test(self):
        correct = _secret(secret_index)
        rotation = [_secret(20 + offset) for offset in range(secret_index)] + [correct]
        header = sign_github(body, correct)
        result = verify_github(body, header, rotation)
        self.assertEqual(result.provider, "github")
        self.assertEqual(result.secret_index, secret_index)
        self.assertIsNone(result.timestamp)
        verify_github(bytearray(body), header, correct)
        verify_github(memoryview(body), header, correct)
        expect_error(self, lambda: verify_github(body + b"x", header, correct), "signature_mismatch")
        wrong = correct + b"-wrong"
        expect_error(self, lambda: verify_github(body, header, wrong), "signature_mismatch")
        expect_error(self, lambda: verify_github(body.decode("latin1"), header, correct), "invalid_body")
        self.assertTrue(header.startswith("sha256="))
        self.assertEqual(len(header), len("sha256=") + 64)
    return test


for body_index, body in enumerate(GITHUB_BODIES):
    for secret_index in range(5):
        add_generated_test(
            TestProviderMatrix,
            "test_github_roundtrip_%02d_%02d" % (body_index, secret_index),
            _make_github_roundtrip(body, secret_index),
        )


def _make_github_upper(index):
    def test(self):
        body = b"case-%d" % index
        secret = _secret(40 + index)
        header = sign_github(body, secret)
        verify_github(body, header.upper().replace("SHA256=", "sha256="), secret)
    return test


for index in range(12):
    add_generated_test(TestProviderMatrix, "test_github_uppercase_hex_%02d" % index, _make_github_upper(index))


def _make_github_malformed(header, code):
    def test(self):
        expect_error(self, lambda: verify_github(b"body", header, _secret(1)), code)
    return test


GITHUB_MALFORMED = [
    ("", "invalid_signature"),
    ("sha1=" + "ab" * 32, "invalid_signature"),
    ("SHA256=" + "ab" * 32, "invalid_signature"),
    ("sha256=", "invalid_encoding"),
    ("sha256=" + "ab" * 31, "invalid_encoding"),
    ("sha256=" + "ab" * 33, "invalid_encoding"),
    ("sha256=" + "a" * 63, "invalid_encoding"),
    ("sha256=" + "zz" * 32, "invalid_encoding"),
    ("sha256= " + "ab" * 32, "invalid_encoding"),
    ("sha256=" + "ab" * 32 + " ", "invalid_encoding"),
    ("sha256=0x" + "ab" * 32, "invalid_encoding"),
    (None, "invalid_signature"),
    (123, "invalid_signature"),
    (b"sha256=" + b"ab" * 32, "invalid_signature"),
]

for index, (header, code) in enumerate(GITHUB_MALFORMED):
    add_generated_test(TestProviderMatrix, "test_github_malformed_%02d" % index, _make_github_malformed(header, code))


STRIPE_BODIES = [b"{}", b'{"type":"event"}', b"raw\x00bytes", b"x" * 512, b""]


def _make_stripe_roundtrip(body, timestamp_index, secret_index):
    def test(self):
        base_timestamp = 1735689600 + timestamp_index * 1000
        offsets = [-299, -120, 0, 120]
        offset = offsets[timestamp_index % len(offsets)]
        timestamp = base_timestamp + offset
        correct = _secret(60 + secret_index)
        rotation = [_secret(70 + offset_index) for offset_index in range(secret_index)] + [correct]
        header = sign_stripe(body, correct, timestamp=timestamp)
        result = verify_stripe(body, header, rotation, tolerance_seconds=300, now=timestamp + 10)
        self.assertEqual(result.provider, "stripe")
        self.assertEqual(result.secret_index, secret_index)
        self.assertEqual(result.timestamp, timestamp)
        tampered = _tamper_hex(header)
        expect_error(
            self,
            lambda: verify_stripe(body, tampered, correct, tolerance_seconds=300, now=timestamp),
            "signature_mismatch",
        )
        expect_error(
            self,
            lambda: verify_stripe(body + b"!", header, correct, tolerance_seconds=300, now=timestamp),
            "signature_mismatch",
        )
    return test


for body_index, body in enumerate(STRIPE_BODIES):
    for timestamp_index in range(4):
        for secret_index in range(3):
            add_generated_test(
                TestProviderMatrix,
                "test_stripe_roundtrip_%02d_%02d_%02d" % (body_index, timestamp_index, secret_index),
                _make_stripe_roundtrip(body, timestamp_index, secret_index),
            )


def _make_stripe_multiple_candidates(index):
    def test(self):
        body = b"multi-%d" % index
        correct = _secret(90 + index)
        timestamp = 1735689600 + index
        valid = sign_stripe(body, correct, timestamp=timestamp)
        wrong_sig = "aa" * 32
        combined = valid + ",v1=" + wrong_sig
        result = verify_stripe(body, combined, correct, tolerance_seconds=300, now=timestamp)
        self.assertEqual(result.secret_index, 0)
    return test


for index in range(12):
    add_generated_test(TestProviderMatrix, "test_stripe_multiple_candidates_%02d" % index, _make_stripe_multiple_candidates(index))


def _make_stripe_malformed(header, code):
    def test(self):
        expect_error(
            self,
            lambda: verify_stripe(b"body", header, _secret(1), tolerance_seconds=300, now=1000),
            code,
        )
    return test


VALID64 = "ab" * 32
STRIPE_MALFORMED = [
    ("", "invalid_signature"),
    ("t=1000", "invalid_signature"),
    ("v1=" + VALID64, "invalid_timestamp"),
    ("t=1000,t=1001,v1=" + VALID64, "invalid_timestamp"),
    ("t=abc,v1=" + VALID64, "invalid_timestamp"),
    ("t=-1,v1=" + VALID64, "invalid_timestamp"),
    ("t=1000,v1=", "invalid_signature"),
    ("t=1000,v1=zz", "invalid_encoding"),
    ("t=1000,v1=" + "ab" * 31, "invalid_encoding"),
    ("t=1000,v1=" + "ab" * 33, "invalid_encoding"),
    ("t=1000,v1=" + "a" * 63, "invalid_encoding"),
    ("t=1000,v1", "invalid_signature"),
    ("t=1000,", "invalid_signature"),
    (",t=1000,v1=" + VALID64, "invalid_signature"),
    ("t =1000,v1=" + VALID64, "invalid_signature"),
    ("t= 1000,v1=" + VALID64, "invalid_signature"),
    ("t=1000, v1=" + VALID64, "invalid_signature"),
    ("t=1000,v1= " + VALID64, "invalid_signature"),
    ("t=1000,v1=" + VALID64 + " ", "invalid_signature"),
    ("t=1000,v1=0x" + VALID64, "invalid_encoding"),
    (None, "invalid_signature"),
    (123, "invalid_signature"),
]

for index, (header, code) in enumerate(STRIPE_MALFORMED):
    add_generated_test(TestProviderMatrix, "test_stripe_malformed_%02d" % index, _make_stripe_malformed(header, code))


def _make_stripe_window(offset, code):
    def test(self):
        timestamp = 1000
        header = sign_stripe(b"body", _secret(2), timestamp=timestamp)
        expect_error(
            self,
            lambda: verify_stripe(b"body", header, _secret(2), tolerance_seconds=300, now=timestamp + offset),
            code,
        )
    return test


for index, (offset, code) in enumerate([(301, "stale_timestamp"), (1000, "stale_timestamp"), (-301, "future_timestamp"), (-1000, "future_timestamp")]):
    add_generated_test(TestProviderMatrix, "test_stripe_window_%02d" % index, _make_stripe_window(offset, code))


SLACK_BODIES = [b"token=x&text=hello", b"{}", b"a" * 256, b"\x00binary", b""]


def _make_slack_roundtrip(body, timestamp_index, secret_index):
    def test(self):
        timestamp = 1735689600 + timestamp_index * 60
        correct = _secret(110 + secret_index)
        rotation = [_secret(120 + item) for item in range(secret_index)] + [correct]
        ts, signature = sign_slack(body, correct, timestamp=timestamp)
        result = verify_slack(body, ts, signature, rotation, tolerance_seconds=300, now=timestamp + 10)
        self.assertEqual(result.provider, "slack")
        self.assertEqual(result.timestamp, timestamp)
        self.assertEqual(result.secret_index, secret_index)
        expect_error(
            self,
            lambda: verify_slack(body + b"&x=1", ts, signature, correct, tolerance_seconds=300, now=timestamp),
            "signature_mismatch",
        )
    return test


for body_index, body in enumerate(SLACK_BODIES):
    for timestamp_index in range(4):
        for secret_index in range(3):
            add_generated_test(
                TestProviderMatrix,
                "test_slack_roundtrip_%02d_%02d_%02d" % (body_index, timestamp_index, secret_index),
                _make_slack_roundtrip(body, timestamp_index, secret_index),
            )


def _make_slack_malformed(timestamp, signature, code):
    def test(self):
        expect_error(
            self,
            lambda: verify_slack(b"body", timestamp, signature, _secret(1), tolerance_seconds=300, now=1000),
            code,
        )
    return test


SLACK_MALFORMED = [
    (1000, "", "invalid_signature"),
    (1000, "v1=" + VALID64, "invalid_signature"),
    (1000, "v0=", "invalid_encoding"),
    (1000, "v0=" + "ab" * 31, "invalid_encoding"),
    (1000, "v0=" + "ab" * 33, "invalid_encoding"),
    (1000, "v0=" + "zz" * 32, "invalid_encoding"),
    (1000, "v0= " + VALID64, "invalid_encoding"),
    (1000, "v0=" + VALID64 + " ", "invalid_encoding"),
    ("abc", "v0=" + VALID64, "invalid_timestamp"),
    (-1, "v0=" + VALID64, "invalid_timestamp"),
    (None, "v0=" + VALID64, "invalid_timestamp"),
    (1000, None, "invalid_signature"),
]

for index, (timestamp, signature, code) in enumerate(SLACK_MALFORMED):
    add_generated_test(TestProviderMatrix, "test_slack_malformed_%02d" % index, _make_slack_malformed(timestamp, signature, code))


STANDARD_BODIES = [b"{}", b'{"type":"message"}', b"\x00bytes", b"z" * 384, b""]


def _standard_headers_for(body, secret, message_id, timestamp, extra_bad=False):
    headers = sign_standard_webhooks(body, secret, message_id, timestamp=timestamp)
    if extra_bad:
        bad = "v1," + base64.b64encode(bytes(32)).decode("ascii")
        headers["webhook-signature"] = bad + " " + headers["webhook-signature"]
    return headers


def _make_standard_roundtrip(body, id_index, secret_index):
    def test(self):
        timestamp = 1735689600 + id_index * 60
        message_id = "msg_%02d" % id_index
        correct = synthetic_standard_secret(150 + secret_index)
        rotation = [synthetic_standard_secret(170 + item) for item in range(secret_index)] + [correct]
        headers = _standard_headers_for(body, correct, message_id, timestamp, extra_bad=(id_index % 2 == 0))
        result = verify_standard_webhooks(body, headers, rotation, tolerance_seconds=300, now=timestamp + 5)
        self.assertEqual(result.provider, "standard-webhooks")
        self.assertEqual(result.secret_index, secret_index)
        self.assertEqual(result.key_id, message_id)
        expect_error(
            self,
            lambda: verify_standard_webhooks(body + b"x", headers, correct, tolerance_seconds=300, now=timestamp),
            "signature_mismatch",
        )
    return test


for body_index, body in enumerate(STANDARD_BODIES):
    for id_index in range(4):
        for secret_index in range(3):
            add_generated_test(
                TestProviderMatrix,
                "test_standard_roundtrip_%02d_%02d_%02d" % (body_index, id_index, secret_index),
                _make_standard_roundtrip(body, id_index, secret_index),
            )


def _make_standard_malformed(mutator, code):
    def test(self):
        timestamp = 1000
        secret = synthetic_standard_secret(200)
        headers = sign_standard_webhooks(b"body", secret, "msg_valid", timestamp=timestamp)
        mutator(headers)
        expect_error(
            self,
            lambda: verify_standard_webhooks(b"body", headers, secret, tolerance_seconds=300, now=1000),
            code,
        )
    return test


STANDARD_MUTATIONS = [
    (lambda h: h.__setitem__("webhook-id", ""), "invalid_webhook_id"),
    (lambda h: h.__setitem__("webhook-id", "   "), "invalid_webhook_id"),
    (lambda h: h.__setitem__("webhook-id", " msg"), "invalid_webhook_id"),
    (lambda h: h.__setitem__("webhook-id", "msg "), "invalid_webhook_id"),
    (lambda h: h.__setitem__("webhook-id", "bad id"), "invalid_webhook_id"),
    (lambda h: h.__setitem__("webhook-id", "x" * 257), "invalid_webhook_id"),
    (lambda h: h.pop("webhook-id"), "missing_header"),
    (lambda h: h.pop("webhook-timestamp"), "missing_header"),
    (lambda h: h.pop("webhook-signature"), "missing_header"),
    (lambda h: h.__setitem__("webhook-timestamp", "abc"), "invalid_timestamp"),
    (lambda h: h.__setitem__("webhook-timestamp", "-1"), "invalid_timestamp"),
    (lambda h: h.__setitem__("webhook-signature", ""), "invalid_signature"),
    (lambda h: h.__setitem__("webhook-signature", "v2,AAAA"), "invalid_signature"),
    (lambda h: h.__setitem__("webhook-signature", "v1"), "invalid_signature"),
    (lambda h: h.__setitem__("webhook-signature", "v1,"), "invalid_encoding"),
    (lambda h: h.__setitem__("webhook-signature", "v1,AAAA"), "invalid_encoding"),
    (lambda h: h.__setitem__("webhook-signature", "v1," + base64.b64encode(bytes(31)).decode("ascii")), "invalid_encoding"),
    (lambda h: h.__setitem__("webhook-signature", "v1," + base64.b64encode(bytes(33)).decode("ascii")), "invalid_encoding"),
    (lambda h: h.__setitem__("webhook-signature", "v1,AAAA  v1,AAAA"), "invalid_signature"),
    (lambda h: h.__setitem__("webhook-signature", " v1,AAAA"), "invalid_signature"),
    (lambda h: h.__setitem__("webhook-signature", "v1,AAAA "), "invalid_signature"),
]

for index, (mutator, code) in enumerate(STANDARD_MUTATIONS):
    add_generated_test(TestProviderMatrix, "test_standard_malformed_%02d" % index, _make_standard_malformed(mutator, code))


def _make_standard_secret_invalid(secret, code="invalid_secret"):
    def test(self):
        expect_error(self, lambda: standard_secret_bytes(secret), code)
    return test


INVALID_STANDARD_SECRETS = [
    ("", "invalid_secret"),
    ("plain", "invalid_secret"),
    ("wh" + "sec", "invalid_secret"),
    ("WHSEC_" + "AAAA", "invalid_secret"),
    ("wh" + "sec" + "_", "invalid_encoding"),
    ("wh" + "sec_" + "!!!!", "invalid_encoding"),
    ("wh" + "sec_" + "A", "invalid_encoding"),
    ("wh" + "sec_" + "AAAA", "invalid_secret"),
    (None, "invalid_secret"),
    (123, "invalid_secret"),
    (object(), "invalid_secret"),
]

for index, (secret, code) in enumerate(INVALID_STANDARD_SECRETS):
    add_generated_test(TestProviderMatrix, "test_standard_secret_invalid_%02d" % index, _make_standard_secret_invalid(secret, code))


class TestProviderBehavior(unittest.TestCase):
    def test_github_header_mapping_is_case_insensitive(self):
        body = b"{}"
        secret = _secret(1)
        header = sign_github(body, secret)
        result = verify_github_headers(body, {"X-HuB-SiGnAtUrE-256": header}, secret)
        self.assertEqual(result.provider, "github")

    def test_stripe_header_mapping_is_case_insensitive(self):
        body = b"{}"
        secret = _secret(2)
        header = sign_stripe(body, secret, timestamp=1000)
        result = verify_stripe_headers(body, {"StRiPe-SiGnAtUrE": header}, secret, now=1000)
        self.assertEqual(result.timestamp, 1000)

    def test_slack_header_mapping_is_case_insensitive(self):
        body = b"x=1"
        secret = _secret(3)
        timestamp, signature = sign_slack(body, secret, timestamp=1000)
        result = verify_slack_headers(
            body,
            {"X-SLACK-REQUEST-TIMESTAMP": timestamp, "X-SLACK-SIGNATURE": signature},
            secret,
            now=1000,
        )
        self.assertEqual(result.provider, "slack")

    def test_verify_webhook_dispatches_github(self):
        body = b"{}"
        secret = _secret(4)
        headers = {"x-hub-signature-256": sign_github(body, secret)}
        self.assertEqual(verify_webhook("github", headers, body, secret).provider, "github")

    def test_verify_webhook_dispatches_standard_alias(self):
        body = b"{}"
        secret = synthetic_standard_secret(230)
        headers = sign_standard_webhooks(body, secret, "msg_alias", timestamp=1000)
        result = verify_webhook("standard", headers, body, secret, now=1000)
        self.assertEqual(result.provider, "standard-webhooks")

    def test_sign_webhook_dispatch(self):
        body = b"{}"
        self.assertTrue(sign_webhook("github", body, _secret(1)).startswith("sha256="))
        self.assertIn("x-slack-signature", sign_webhook("slack", body, _secret(1), timestamp=1000))
        self.assertIn("webhook-signature", sign_webhook("standard", body, synthetic_standard_secret(231), timestamp=1000, webhook_id="msg_x"))

    def test_unknown_provider_rejected(self):
        expect_error(self, lambda: sign_webhook("unknown", b"{}", _secret(1)), "invalid_provider")

    def test_missing_required_header(self):
        expect_error(self, lambda: verify_github_headers(b"{}", {}, _secret(1)), "missing_header")

    def test_non_mapping_headers_rejected(self):
        expect_error(self, lambda: verify_github_headers(b"{}", [], _secret(1)), "invalid_headers")

    def test_duplicate_case_variant_header_rejected(self):
        body = b"{}"
        secret = _secret(1)
        header = sign_github(body, secret)
        headers = {"x-hub-signature-256": header, "X-Hub-Signature-256": header}
        expect_error(self, lambda: verify_github_headers(body, headers, secret), "invalid_headers")

    def test_multi_value_header_rejected(self):
        body = b"{}"
        secret = _secret(1)
        header = sign_github(body, secret)
        expect_error(self, lambda: verify_github_headers(body, {"x-hub-signature-256": [header, header]}, secret), "invalid_headers")

    def test_rotation_size_is_bounded(self):
        secrets = [_secret(index) for index in range(17)]
        expect_error(self, lambda: verify_github(b"{}", sign_github(b"{}", _secret(1)), secrets), "invalid_secret")

    def test_replay_protector_consumes_signature_once(self):
        body = b"replay"
        secret = _secret(5)
        header = sign_github(body, secret)
        replay = ReplayProtector(clock=lambda: 1000.0)
        verify_github(body, header, secret, replay_protector=replay)
        expect_error(self, lambda: verify_github(body, header, secret, replay_protector=replay), "replay")

    def test_validate_webhook_id_accepts_visible_unicode(self):
        self.assertEqual(validate_webhook_id("msg-café"), "msg-café")

    def test_sign_standard_requires_id(self):
        expect_error(self, lambda: sign_standard_webhooks(b"{}", synthetic_standard_secret(240), ""), "invalid_webhook_id")

    def test_standard_webhook_id_rejects_full_stop_delimiter(self):
        for webhook_id in ("a.1", "msg.part", "."):
            expect_error(self, lambda: validate_webhook_id(webhook_id), "invalid_webhook_id")
            expect_error(
                self,
                lambda: sign_standard_webhooks(b"{}", synthetic_standard_secret(241), webhook_id, timestamp=1000),
                "invalid_webhook_id",
            )

    def test_stripe_replay_key_excludes_unauthenticated_extra_candidates(self):
        body = b"stripe-replay"
        secret = _secret(6)
        header = sign_stripe(body, secret, timestamp=1000)
        replay = ReplayProtector(clock=lambda: 1000.0)
        verify_stripe(body, header, secret, now=1000, replay_protector=replay)
        mutated = header + ",v1=" + "aa" * 32
        expect_error(
            self,
            lambda: verify_stripe(body, mutated, secret, now=1000, replay_protector=replay),
            "replay",
        )

    def test_standard_replay_key_excludes_unauthenticated_extra_candidates(self):
        body = b"standard-replay"
        secret = synthetic_standard_secret(242)
        headers = sign_standard_webhooks(body, secret, "msg_replay", timestamp=1000)
        replay = ReplayProtector(clock=lambda: 1000.0)
        verify_standard_webhooks(body, headers, secret, now=1000, replay_protector=replay)
        mutated = dict(headers)
        mutated["webhook-signature"] = "v1," + base64.b64encode(bytes(32)).decode("ascii") + " " + headers["webhook-signature"]
        expect_error(
            self,
            lambda: verify_standard_webhooks(body, mutated, secret, now=1000, replay_protector=replay),
            "replay",
        )

    def test_body_size_is_bounded_at_one_mebibyte(self):
        boundary = b"x" * MAX_BODY_BYTES
        self.assertTrue(sign_github(boundary, _secret(7)).startswith("sha256="))
        too_large = b"x" * (MAX_BODY_BYTES + 1)
        expect_error(self, lambda: sign_github(too_large, _secret(7)), "body_too_large")
        expect_error(
            self,
            lambda: verify_github(too_large, "sha256=" + "ab" * 32, _secret(7)),
            "body_too_large",
        )

    def test_stripe_signature_header_length_is_bounded(self):
        header = "t=1000,v1=" + "ab" * 32 + ",v0=" + "x" * 4096
        expect_error(
            self,
            lambda: verify_stripe(b"body", header, _secret(8), now=1000),
            "invalid_signature",
        )


if __name__ == "__main__":
    unittest.main()
