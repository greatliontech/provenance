# provenance

Pure-Go offline provenance verification of git objects and OCI images:

- **Sigstore keyless verification**: gitsign detached CMS signatures over raw commit (`gpgsig` / `gpgsig-sha256`) and annotated-tag bytes, cosign Bundle v0.3 (`application/vnd.dev.sigstore.bundle.v0.3+json`) and legacy simple-signing envelopes over OCI manifest digests, Fulcio identity extraction and `glob`/`regexp` policy matching, Rekor v1 and Rekor v2 transparency proofs (RFC 8785 JCS canonicalization, RFC 6962 Merkle inclusion, signed entry timestamps, Rekor v1/v2 signed-note checkpoints), RFC 6962 Certificate Transparency precertificate SCT verification, and RFC 3161 signed timestamps — all verified against a caller-pinned `trusted_root.json` with zero network access and zero upstream `sigstore`/`cosign`/`gitsign`/`protobuf` runtime dependencies.
- **Pinned-key verification**: OpenPGP (`PGP SIGNATURE`), OpenSSH (`SSH SIGNATURE`, including FIDO `sk-*` security keys with mandatory user presence), and PKIX (`PUBLIC KEY` over OCI image bundles and simple-signing envelopes) verified directly against caller-pinned public keys.
- **Existential policy evaluation**: `VerifyObject` and `VerifyImageCarriers` evaluate multi-signature git commits/tags and multi-carrier OCI artifacts against a combined `Policy` of Sigstore identities and pinned keys, succeeding on the first cryptographically valid match and failing closed otherwise.

The authoritative contract lives in `docs/specs/verification.md`.
