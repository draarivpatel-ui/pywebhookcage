# Good first issues

These are bounded contributions suitable for a first pull request.

## 1. Add framework integration examples

Write small examples showing exact raw-body preservation in common Python frameworks. Include the incorrect parsed-body pattern only as a warning. Do not add framework dependencies.

## 2. Expand documentation diagrams

Document the signed byte strings for GitHub, Stripe, Slack, and Standard Webhooks with byte-level examples. Keep secrets synthetic and clearly labeled.

## 3. Add interoperability vectors

Add test vectors generated independently from the implementation, with source and generation steps documented. Do not copy live secret material or real production signatures.

## 4. Improve CLI usability

Add clearer usage errors while preserving stable error codes and the rule that secrets are read only from files.

## 5. Add type checking coverage

Add strict type annotations or type tests without introducing runtime dependencies. `py.typed` must remain packaged.

## 6. Review SSRF documentation

Improve guidance on connection-time DNS pinning and safe HTTP client integration. Do not weaken validator defaults.
