# Contributing

## Development setup

Use Python 3.9 or newer. The package has no runtime dependencies.

```sh
git clone https://github.com/draarivpatel-ui/pywebhookcage.git
cd pywebhookcage
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Rules for changes

- Keep runtime code standard-library only.
- Preserve exact raw-byte behavior for signed bodies.
- Never accept text input where exact bytes are required.
- Use constant-time comparison for complete fixed-length HMAC values.
- Keep signature candidate counts, rotation size, timestamps, replay windows, URL lengths, and DNS answers bounded.
- Reject malformed input rather than repairing it silently.
- Add regression tests for every security fix.
- Do not commit real secrets, endpoints, personal data, or generated build output.

## Verification before a pull request

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 examples/verify_github.py
python3 examples/stripe_rotation.py
python3 examples/validate_outbound.py
python3 -m pip install build
python3 -m build
python3 scripts/check_dist.py dist
```

Remove `build/`, `dist/`, `*.egg-info`, and `__pycache__` directories after local verification.

## Commit and pull request expectations

Keep changes focused. Explain the security invariant that changed, cite the tests that prove it, and describe any compatibility impact. A pull request must pass the Python 3.9 through 3.13 CI matrix.
