# Security Policy

## Reporting a Vulnerability

Please do **not** report security vulnerabilities (such as signature
verification bypasses, certificate/timestamp validation flaws, identity policy
bypasses, panics, or resource-exhaustion bugs on untrusted signatures or
bundles) through public GitHub issues.

Report vulnerabilities privately through GitHub's
[Private Vulnerability Reporting](https://github.com/greatliontech/provenance/security/advisories/new)
for this repository. Include:

- The affected commit or version tag
- The triggering git object, OCI carrier, trusted root, key, or policy
- Observed behavior versus the contract in
  [`docs/specs/verification.md`](docs/specs/verification.md)

## Security Boundaries

- `provenance` performs zero network I/O. Trust anchors (`TrustedRoot` and
  `PinnedKey`) are caller-supplied and must be obtained and pinned out of band.
- `Verify` with `requireTransparency` set to `false` (or
  `Policy.RequireTransparency: false`) performs certificate-only verification
  at the leaf certificate's self-asserted `NotBefore` time without a Rekor
  transparency entry, CT SCT check, or Fulcio authority validity-window check.
  That mode proves nothing about when the short-lived signing key was live.
  Enable `requireTransparency` (or `Policy.RequireTransparency: true`) whenever
  signed-time proof is required.
- Keyless OCI image verification (`VerifyImage` and `VerifyImageCarriers`)
  always requires both a cryptographically verified transparency-log entry and
  a signed time (from a signed entry timestamp or an RFC 3161 timestamp)
  alongside the Fulcio chain and CT SCT.
- Callers reading untrusted git objects, bundles, or trusted roots from disk or
  the network are responsible for bounding input size before passing byte
  slices into `provenance`.
