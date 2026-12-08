// Package provtest is a pure-Go synthetic Sigstore and pinned-key
// fixture builder for tests in provenance and its consumers: a Fulcio CA
// with an embedded-SCT Certificate Transparency log, a Rekor log
// signing entry timestamps and checkpoints, an RFC 3161 Timestamp
// Authority, and pinned-key builders for OpenPGP, SSH (including FIDO
// sk-*), and PKIX public keys.
//
// Its markers and wire encodings are spelled independently of provenance's
// verifier constants so tests exercise real protocol shapes rather than
// shared symbols. A Sigstore is safe for concurrent use once built.
package provtest
