"""Shared unittest helpers for pywebhookcage."""
from __future__ import annotations

import base64
import os
import subprocess
import sys

from pywebhookcage import WebhookCageError


def add_generated_test(cls, name, func):
    if hasattr(cls, name):
        raise RuntimeError("duplicate generated test name: " + name)
    setattr(cls, name, func)


def expect_error(testcase, fn, code):
    try:
        fn()
    except WebhookCageError as exc:
        testcase.assertEqual(exc.code, code)
        return exc
    testcase.fail("expected " + code)


def run_cli(args, input_bytes=None, cwd=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = "src"
    return subprocess.run(
        [sys.executable, "-m", "pywebhookcage"] + list(args),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        check=False,
    )


def synthetic_standard_secret(seed=0, size=32):
    raw = bytes(((seed + index * 17) % 256 for index in range(size)))
    return "wh" + "sec" + "_" + base64.b64encode(raw).decode("ascii")


def public_resolver(host):
    return ["93.184.216.34"]


def pair_resolver(first="93.184.216.34", second="2606:2800:220:1:248:1893:25c8:1946"):
    def resolve(host):
        return [first, second]
    return resolve
