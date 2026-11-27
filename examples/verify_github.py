#!/usr/bin/env python3
"""Verify a GitHub-style webhook signature using exact raw bytes."""

from pywebhookcage import ReplayProtector, sign_github, verify_github


def main() -> int:
    body = b'{"action":"opened","id":123}'
    secret = b"example-github-secret"
    header = sign_github(body, secret)
    replay = ReplayProtector(ttl_seconds=300, max_entries=16, clock=lambda: 1000.0)
    result = verify_github(body, header, [secret], replay_protector=replay)
    print("verified", result.provider, "key", result.secret_index)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
