// Package provenance verifies the provenance of git objects and OCI
// images, fully offline (docs/specs/verification.md).
//
// For git commits and annotated tags, provenance verifies:
//   - Sigstore keyless CMS signatures (Verify) over exact git-core raw
//     object bytes against a caller-pinned TrustedRoot, including
//     embedded Rekor transparency-log proofs (OID 1.3.6.1.4.1.57264.3.1),
//     Rekor v1/v2 signed checkpoints, Fulcio OIDC extensions and SANs,
//     and RFC 6962 Certificate Transparency SCTs judged at the signed
//     integration time.
//   - Pinned-key OpenPGP (RFC 9580) and OpenSSH SSHSIG (including FIDO
//     sk-* hardware keys) signatures (VerifyPinned) against caller-pinned
//     public keys (ParsePinnedKey).
//   - Existential multi-signature evaluation (VerifyObject) across
//     commits or tags carrying multiple signatures under a combined
//     Policy.
//
// For OCI image manifests and indexes, provenance verifies:
//   - Sigstore Bundle v0.3 DSSE envelopes and cosign simple-signing
//     envelopes against a caller-pinned TrustedRoot (VerifyImage),
//     checking Rekor v1/v2 inclusion proofs, signed entry timestamps,
//     signed checkpoints, RFC 3161 timestamps, Fulcio chains, and
//     embedded CT SCTs at the signed time.
//   - Key-signed bundles and simple-signing envelopes against
//     caller-pinned PKIX public keys (VerifyImagePinned).
//   - Existential multi-carrier evaluation (VerifyImageCarriers) across
//     any sequence of image carriers under a combined Policy.
//
// No network service is ever queried, and all cryptographic parsing —
// CMS/PKCS#7, X.509/Fulcio extensions, RFC 6962 CT SCTs and Merkle
// inclusion proofs, RFC 3161 timestamp tokens, DSSE/in-toto statements,
// and RFC 8785 JCS canonicalization — is implemented directly in pure Go.
package provenance

// Error is a constant sentinel error returned by provenance verification.
type Error string

func (e Error) Error() string { return string(e) }
