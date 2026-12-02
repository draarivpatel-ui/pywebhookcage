"""CLI behavior, packaging metadata, and repository hygiene tests."""
from __future__ import annotations

import base64
import json
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from helpers import run_cli, synthetic_standard_secret

ROOT = Path(__file__).resolve().parents[1]


class TestCli(unittest.TestCase):
    def test_version_exits_zero(self):
        result = run_cli(["--version"], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assertIn(b"pywebhookcage 1.0.0", result.stdout)

    def test_usage_exits_two(self):
        result = run_cli([], cwd=ROOT)
        self.assertEqual(result.returncode, 2)

    def test_github_sign_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            body = root / "body.bin"
            secret = root / "secret.txt"
            body.write_bytes(b'{"cli":true}')
            secret.write_bytes(b"cli-signing-secret")
            signed = run_cli(["sign", "github", "--secret-file", str(secret), "--body-file", str(body)], cwd=ROOT)
            self.assertEqual(signed.returncode, 0, signed.stderr.decode("utf-8", "replace"))
            signature = signed.stdout.decode("ascii").strip()
            verified = run_cli([
                "verify", "github", "--secret-file", str(secret), "--body-file", str(body), "--signature", signature,
            ], cwd=ROOT)
            self.assertEqual(verified.returncode, 0, verified.stderr.decode("utf-8", "replace"))
            payload = json.loads(verified.stdout.decode("utf-8"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["result"]["provider"], "github")

    def test_stripe_sign_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            body = root / "body.bin"
            secret = root / "secret.txt"
            timestamp = int(time.time())
            body.write_bytes(b'{"type":"cli"}')
            secret.write_bytes(b"cli-stripe-secret")
            signed = run_cli([
                "sign", "stripe", "--secret-file", str(secret), "--body-file", str(body), "--timestamp", str(timestamp),
            ], cwd=ROOT)
            self.assertEqual(signed.returncode, 0, signed.stderr.decode("utf-8", "replace"))
            signature = signed.stdout.decode("ascii").strip()
            verified = run_cli([
                "verify", "stripe", "--secret-file", str(secret), "--body-file", str(body), "--signature", signature,
            ], cwd=ROOT)
            self.assertEqual(verified.returncode, 0, verified.stderr.decode("utf-8", "replace"))
            self.assertEqual(json.loads(verified.stdout.decode("utf-8"))["result"]["provider"], "stripe")

    def test_slack_sign_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            body = root / "body.bin"
            secret = root / "secret.txt"
            timestamp = int(time.time())
            body.write_bytes(b"text=hello")
            secret.write_bytes(b"cli-slack-secret")
            signed = run_cli([
                "sign", "slack", "--secret-file", str(secret), "--body-file", str(body), "--timestamp", str(timestamp),
            ], cwd=ROOT)
            self.assertEqual(signed.returncode, 0, signed.stderr.decode("utf-8", "replace"))
            sign_payload = json.loads(signed.stdout.decode("utf-8"))
            verified = run_cli([
                "verify", "slack", "--secret-file", str(secret), "--body-file", str(body),
                "--signature", sign_payload["signature"], "--timestamp", sign_payload["timestamp"],
            ], cwd=ROOT)
            self.assertEqual(verified.returncode, 0, verified.stderr.decode("utf-8", "replace"))
            self.assertEqual(json.loads(verified.stdout.decode("utf-8"))["result"]["provider"], "slack")

    def test_standard_sign_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            body = root / "body.bin"
            secret = root / "secret.txt"
            timestamp = int(time.time())
            body.write_bytes(b'{"standard":true}')
            secret.write_text(synthetic_standard_secret(250), encoding="ascii")
            signed = run_cli([
                "sign", "standard-webhooks", "--secret-file", str(secret), "--body-file", str(body),
                "--timestamp", str(timestamp), "--webhook-id", "msg_cli",
            ], cwd=ROOT)
            self.assertEqual(signed.returncode, 0, signed.stderr.decode("utf-8", "replace"))
            headers = json.loads(signed.stdout.decode("utf-8"))
            verified = run_cli([
                "verify", "standard-webhooks", "--secret-file", str(secret), "--body-file", str(body),
                "--signature", headers["webhook-signature"], "--timestamp", headers["webhook-timestamp"],
                "--webhook-id", headers["webhook-id"],
            ], cwd=ROOT)
            self.assertEqual(verified.returncode, 0, verified.stderr.decode("utf-8", "replace"))
            self.assertEqual(json.loads(verified.stdout.decode("utf-8"))["result"]["provider"], "standard-webhooks")

    def test_validate_url_public_ip(self):
        result = run_cli(["validate-url", "https://8.8.8.8/hook", "--no-resolve"], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(payload["result"]["host"], "8.8.8.8")

    def test_validate_url_success_hides_path_and_query(self):
        result = run_cli([
            "validate-url", "https://8.8.8.8/services/T0/B0/pathcanary?token=querycanary", "--no-resolve",
        ], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        for canary in (b"pathcanary", b"querycanary", b"services"):
            self.assertNotIn(canary, result.stdout)
            self.assertNotIn(canary, result.stderr)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(payload["result"]["url"], "https://8.8.8.8/[redacted]?[redacted]")
        self.assertEqual(payload["result"]["host"], "8.8.8.8")

    def test_validate_url_root_path_is_kept(self):
        result = run_cli(["validate-url", "https://8.8.8.8/", "--no-resolve"], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assertEqual(json.loads(result.stdout.decode("utf-8"))["result"]["url"], "https://8.8.8.8/")

    def test_validate_url_loopback_rejected(self):
        result = run_cli(["validate-url", "https://127.0.0.1/hook", "--no-resolve"], cwd=ROOT)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"non_global_ip", result.stderr)

    def test_verify_failure_does_not_print_secret(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            body = root / "body.bin"
            secret = root / "secret.txt"
            body.write_bytes(b"{}")
            secret.write_bytes(b"secret-not-in-output")
            result = run_cli([
                "verify", "github", "--secret-file", str(secret), "--body-file", str(body), "--signature", "sha256=" + "ab" * 32,
            ], cwd=ROOT)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"secret-not-in-output", result.stdout + result.stderr)

    def test_sign_verify_and_url_output_do_not_print_secret_material(self):
        marker = b"unit-test-webhook-secret-material"
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            body = root / "body.bin"
            secret = root / "secret.txt"
            body.write_bytes(b"{}")
            secret.write_bytes(marker)
            signed = run_cli(["sign", "github", "--secret-file", str(secret), "--body-file", str(body)], cwd=ROOT)
            self.assertEqual(signed.returncode, 0, signed.stderr.decode("utf-8", "replace"))
            self.assertNotIn(marker, signed.stdout + signed.stderr)
            signature = signed.stdout.decode("ascii").strip()
            verified = run_cli([
                "verify", "github", "--secret-file", str(secret), "--body-file", str(body), "--signature", signature,
            ], cwd=ROOT)
            self.assertEqual(verified.returncode, 0, verified.stderr.decode("utf-8", "replace"))
            self.assertNotIn(marker, verified.stdout + verified.stderr)
            payload = json.loads(verified.stdout.decode("utf-8"))
            self.assertNotIn(marker.decode("ascii"), json.dumps(payload, sort_keys=True))
            slack = run_cli(["sign", "slack", "--secret-file", str(secret), "--body-file", str(body)], cwd=ROOT)
            self.assertEqual(slack.returncode, 0, slack.stderr.decode("utf-8", "replace"))
            self.assertNotIn(marker, slack.stdout + slack.stderr)
            standard_secret = root / "standard.txt"
            standard_secret.write_bytes(b"whsec_" + base64.b64encode(marker))
            standard = run_cli([
                "sign", "standard-webhooks", "--secret-file", str(standard_secret), "--body-file", str(body),
                "--webhook-id", "msg_unit",
            ], cwd=ROOT)
            self.assertEqual(standard.returncode, 0, standard.stderr.decode("utf-8", "replace"))
            self.assertNotIn(marker, standard.stdout + standard.stderr)
            self.assertNotIn(base64.b64encode(marker), standard.stdout + standard.stderr)
            failed = run_cli([
                "verify", "github", "--secret-file", str(secret), "--body-file", str(body), "--signature", "sha256=" + "ab" * 32,
            ], cwd=ROOT)
            self.assertEqual(failed.returncode, 1)
            self.assertNotIn(marker, failed.stdout + failed.stderr)
        rejected = run_cli([
            "validate-url", "https://user:" + marker.decode("ascii") + "@8.8.8.8/hook", "--no-resolve",
        ], cwd=ROOT)
        self.assertEqual(rejected.returncode, 1)
        self.assertNotIn(marker, rejected.stdout + rejected.stderr)

    def test_cli_rejects_oversized_body_before_reading_it_all(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            body = root / "body.bin"
            secret = root / "secret.txt"
            body.write_bytes(b"x" * (1024 * 1024 + 1))
            secret.write_bytes(b"cli-signing-secret")
            result = run_cli(["sign", "github", "--secret-file", str(secret), "--body-file", str(body)], cwd=ROOT)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"body_too_large", result.stderr)


class TestRepositoryHygiene(unittest.TestCase):
    def tracked_files(self):
        result = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        output = []
        for item in result.stdout.split(b"\x00"):
            if not item:
                continue
            relative = item.decode("utf-8")
            normalized = relative.replace("\\", "/")
            if "__pycache__" in normalized or normalized.endswith((".pyc", ".pyo")) or normalized.startswith(".git/"):
                continue
            output.append(relative)
        return output

    def read_tracked(self, relative):
        return (ROOT / relative).read_bytes()

    def test_index_is_populated(self):
        self.assertGreater(len(self.tracked_files()), 20)

    def test_no_em_or_en_dashes_in_tracked_files(self):
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if b"\xe2\x80\x94" in data or b"\xe2\x80\x93" in data:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_local_user_paths_in_tracked_files(self):
        needle = ("/" + "Users" + "/").encode("utf-8")
        bad = []
        for relative in self.tracked_files():
            if needle in self.read_tracked(relative):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_coauthored_trailer_in_tracked_files(self):
        needle = ("Co-" + "Authored" + "-By:").encode("utf-8")
        bad = []
        for relative in self.tracked_files():
            if needle in self.read_tracked(relative):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_common_personal_mailbox_patterns_in_tracked_files(self):
        patterns = [
            re.compile(rb"@" + rb"gmail\.com", re.IGNORECASE),
            re.compile(rb"@" + rb"googlemail\.com", re.IGNORECASE),
            re.compile(rb"@" + rb"outlook\.com", re.IGNORECASE),
            re.compile(rb"@" + rb"hotmail\.com", re.IGNORECASE),
        ]
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if any(pattern.search(data) for pattern in patterns):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_tracked_bytecode_or_build_output(self):
        bad = []
        for relative in self.tracked_files():
            normalized = relative.replace("\\", "/")
            if "__pycache__" in normalized or normalized.endswith((".pyc", ".pyo")) or normalized.startswith(("build/", "dist/")) or ".egg-info/" in normalized:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_tracked_text_files_lf_only(self):
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if b"\x00" in data:
                continue
            if b"\r" in data:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_tests_do_not_contain_complete_vendor_token_fixture_literals(self):
        patterns = [
            re.compile(rb"A" + b"KIA[0-9A-Z]{16}"),
            re.compile(rb"g" + b"hp_[A-Za-z0-9]{20,}"),
            re.compile(rb"github" + b"_pat_[A-Za-z0-9_]{20,}"),
            re.compile(rb"s" + b"k_(live|test)_[A-Za-z0-9]{10,}"),
            re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}"),
            re.compile(rb"wh" + b"sec_[A-Za-z0-9+/]{8,}={0,2}"),
        ]
        bad = []
        for relative in self.tracked_files():
            if not relative.startswith("tests/") or not relative.endswith(".py"):
                continue
            data = self.read_tracked(relative)
            if any(pattern.search(data) for pattern in patterns):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_pyproject_has_zero_runtime_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)
        self.assertIn('version = "1.0.0"', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('pywebhookcage = "pywebhookcage.cli:main"', text)

    def test_publish_workflow_is_release_only_oidc(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
        self.assertIn("types: [published]", text)
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertNotIn("workflow_dispatch", text)

    def test_ci_matrix_covers_python_39_through_313(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"%s"' % version, text)
        self.assertIn("ubuntu-24.04", text)

    def test_distribution_checker_exists(self):
        self.assertTrue((ROOT / "scripts/check_dist.py").is_file())

    def test_examples_exist(self):
        for name in ("verify_github.py", "stripe_rotation.py", "validate_outbound.py"):
            self.assertTrue((ROOT / "examples" / name).is_file())

    def test_py_typed_exists(self):
        self.assertTrue((ROOT / "src/pywebhookcage/py.typed").is_file())

    def test_unittest_suite_has_at_least_600_tests(self):
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))

        def count_tests(item):
            if isinstance(item, unittest.TestSuite):
                return sum(count_tests(child) for child in item)
            return 1

        self.assertGreaterEqual(count_tests(suite), 600)


if __name__ == "__main__":
    unittest.main()
