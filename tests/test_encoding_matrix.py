"""Generated strict encoding and byte-handling matrix tests."""
from __future__ import annotations

import base64
import unittest

from pywebhookcage import (
    ct_equal,
    decode_base64,
    decode_hex,
    encode_base64,
    encode_hex,
    parse_timestamp,
    require_bytes,
    secret_bytes,
)

from helpers import add_generated_test, expect_error


class TestEncodingMatrix(unittest.TestCase):
    pass


class TestEncodingBehavior(unittest.TestCase):
    def test_require_bytes_returns_exact_bytes(self):
        body = b"exact\x00bytes"
        self.assertIs(require_bytes(body), body)

    def test_require_bytes_copies_bytearray(self):
        source = bytearray(b"mutable")
        copied = require_bytes(source)
        source[0] = 88
        self.assertEqual(copied, b"mutable")

    def test_require_bytes_copies_memoryview(self):
        self.assertEqual(require_bytes(memoryview(b"view")), b"view")

    def test_decode_hex_accepts_uppercase(self):
        self.assertEqual(decode_hex("A0FF"), bytes([0xA0, 0xFF]))

    def test_decode_base64_empty_is_rejected(self):
        expect_error(self, lambda: decode_base64(""), "invalid_encoding")

    def test_encode_round_trips_binary_values(self):
        raw = bytes(range(256))
        self.assertEqual(decode_hex(encode_hex(raw)), raw)
        self.assertEqual(decode_base64(encode_base64(raw)), raw)

    def test_secret_bytes_utf8_text(self):
        self.assertEqual(secret_bytes("signing secret"), b"signing secret")

    def test_secret_bytes_bytes_like(self):
        self.assertEqual(secret_bytes(bytearray(b"abc")), b"abc")
        self.assertEqual(secret_bytes(memoryview(b"abc")), b"abc")


def _make_valid_hex(raw, uppercase):
    def test(self):
        encoded = raw.hex().upper() if uppercase else raw.hex()
        self.assertEqual(decode_hex(encoded), raw)
        self.assertEqual(decode_hex(encoded, expected_length=len(raw)), raw)
    return test


for index in range(1, 40):
    raw = bytes(((index * 31 + offset * 17) % 256 for offset in range(index)))
    add_generated_test(TestEncodingMatrix, "test_hex_valid_%02d" % index, _make_valid_hex(raw, index % 2 == 0))


INVALID_HEX = [
    "", "0", "abc", "0x00", "00x1", "gg", "GG", "zz", " 00", "00 ", "0 0",
    "00\t", "00\n", "00\r", "-1", "+1", "00-1", "00/1", "00:1", "00_1",
    "é0", "0é", "\x0000", "00\x00", "0x", "X0", "0X00", "--", "++", "..",
    "aa bb", "aa\vbb", "aa\fbb", "aa\u00a0bb", "12345", "ff\xff", "AA=.", "11//",
    "22~~", "33@@", "44##", "55$$", "66%%", "77^^", "88&&", "99**",
]

for index, value in enumerate(INVALID_HEX):
    def make_invalid_hex(value):
        def test(self):
            expect_error(self, lambda: decode_hex(value), "invalid_encoding")
        return test
    add_generated_test(TestEncodingMatrix, "test_hex_invalid_%02d" % index, make_invalid_hex(value))


def _make_hex_wrong_length(length):
    def test(self):
        expect_error(self, lambda: decode_hex("ab" * length, expected_length=length + 1), "invalid_encoding")
    return test


for length in range(1, 21):
    add_generated_test(TestEncodingMatrix, "test_hex_wrong_length_%02d" % length, _make_hex_wrong_length(length))


def _make_valid_base64(length):
    def test(self):
        raw = bytes(((length * 13 + index * 7) % 256 for index in range(length)))
        encoded = base64.b64encode(raw).decode("ascii")
        self.assertEqual(decode_base64(encoded), raw)
        self.assertEqual(decode_base64(encoded, expected_length=length), raw)
    return test


for length in range(1, 33):
    add_generated_test(TestEncodingMatrix, "test_base64_valid_%02d" % length, _make_valid_base64(length))


INVALID_BASE64 = [
    "", "A", "AA", "AAA", "AAAAA", "AA==AA==", "AA=A", "A===", "====",
    "===A", "AA==\n", " AA==", "AA== ", "AA==\t", "AA==\r", "AA-=",
    "AA_=", "AA*=", "AA\x00=", "éA==", "AAé=", "Zh==", "Zm9=", "AB==",
    "AAF=", "///=", "+++=", "Zm9v\n", "Zm9v ", " Zm9v", "Zm 9v", "Zm\t9v",
    "Zm9v==", "Zg", "Zg=", "Zg===", "Zg=+", "Zg=-", "Zg=_", "Zg=é",
    "Zg=Z", "Zg==Z", "Zg==\x00", "Zg==\u00a0", "Zm9v====", "Zm9v=A==",
]

for index, value in enumerate(INVALID_BASE64):
    def make_invalid_base64(value):
        def test(self):
            expect_error(self, lambda: decode_base64(value), "invalid_encoding")
        return test
    add_generated_test(TestEncodingMatrix, "test_base64_invalid_%02d" % index, make_invalid_base64(value))


def _make_base64_wrong_length(length):
    def test(self):
        encoded = base64.b64encode(bytes(length)).decode("ascii")
        expect_error(self, lambda: decode_base64(encoded, expected_length=length + 1), "invalid_encoding")
    return test


for length in range(1, 21):
    add_generated_test(TestEncodingMatrix, "test_base64_wrong_length_%02d" % length, _make_base64_wrong_length(length))


VALID_TIMESTAMPS = [
    0, 1, 999, 1000, 1735689600, 2 ** 31 - 1, 2 ** 32, 2 ** 53,
    "0", "1", "999", "1000", "1735689600", str(2 ** 31 - 1), str(2 ** 32),
    "0001", "0000000000000000001", str(2 ** 63 - 1), 2 ** 63 - 1,
]

for index, value in enumerate(VALID_TIMESTAMPS):
    def make_valid_timestamp(value):
        def test(self):
            parsed = parse_timestamp(value)
            self.assertIsInstance(parsed, int)
            self.assertGreaterEqual(parsed, 0)
        return test
    add_generated_test(TestEncodingMatrix, "test_timestamp_valid_%02d" % index, make_valid_timestamp(value))


INVALID_TIMESTAMPS = [
    "", " ", " 1 ", "-1", "+1", "1.0", "1e3", "0x10", "1_000", "abc",
    "١٢٣", "1\n", "1\t", "1 ", " 1", "--1", "++1", "NaN", "Infinity",
    str(2 ** 63), str(2 ** 63 + 1), "1" * 20, "9" * 19, True, False, None,
    1.5, -1, [], {}, b"1",
]

for index, value in enumerate(INVALID_TIMESTAMPS):
    def make_invalid_timestamp(value):
        def test(self):
            expect_error(self, lambda: parse_timestamp(value), "invalid_timestamp")
        return test
    add_generated_test(TestEncodingMatrix, "test_timestamp_invalid_%02d" % index, make_invalid_timestamp(value))


def _make_ct_equal(length):
    def test(self):
        left = bytes([length % 256]) * length
        right_same = bytes(left)
        right_diff = bytearray(left)
        right_diff[-1] ^= 1
        self.assertTrue(ct_equal(left, right_same))
        self.assertFalse(ct_equal(left, bytes(right_diff)))
        self.assertFalse(ct_equal(left, left + b"x"))
    return test


for length in range(1, 33):
    add_generated_test(TestEncodingMatrix, "test_ct_equal_%02d" % length, _make_ct_equal(length))


INVALID_BODY_VALUES = [
    "text", "", "{}", 0, 1, True, False, None, [], {}, {"x": 1}, ["x"],
    object(), 1.5, complex(1, 2), tuple(), frozenset(), set(), range(3),
]

for index, value in enumerate(INVALID_BODY_VALUES):
    def make_invalid_body(value):
        def test(self):
            expect_error(self, lambda: require_bytes(value), "invalid_body")
        return test
    add_generated_test(TestEncodingMatrix, "test_body_invalid_%02d" % index, make_invalid_body(value))


INVALID_SECRET_VALUES = [
    "", " ", "\t", "\n", b"", bytearray(), memoryview(b""), None, 0, 1,
    True, False, [], {}, object(), 1.5, "x" * 4097, b"x" * 4097,
]

for index, value in enumerate(INVALID_SECRET_VALUES):
    def make_invalid_secret(value):
        def test(self):
            expect_error(self, lambda: secret_bytes(value), "invalid_secret")
        return test
    add_generated_test(TestEncodingMatrix, "test_secret_invalid_%02d" % index, make_invalid_secret(value))


if __name__ == "__main__":
    unittest.main()
