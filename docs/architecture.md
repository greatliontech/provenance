# Architecture

`provenance` is a pure-Go, fully offline verifier for signed git objects
(commits and annotated tags) and OCI image carriers (Sigstore Bundle v0.3 and
cosign simple-signing envelopes). Its observable contract is specified in
[`docs/specs/verification.md`](specs/verification.md).

## Design Goals

- **Zero network I/O:** Every trust anchor is caller-pinned in memory
  (`TrustedRoot` or `PinnedKey`). No TUF fetch, Rekor query, Fulcio lookup, or
  OCSP/CRL call exists anywhere in the library.
- **Minimal dependency footprint:** Root module direct runtime dependencies are
  limited to the Go standard library, `golang.org/x/crypto`,
  `golang.org/x/mod/sumdb/note`, `github.com/ProtonMail/go-crypto`, and
  `github.com/greatliontech/glob`. No upstream `sigstore`, `cosign`,
  `gitsign`, `rekor`, `protobuf`, `go-git`, or cloud SDK packages enter the
  module graph.
- **Fail closed on malformed or ambiguous inputs:** All wire parsers enforce
  strict structural validation, reject trailing garbage and duplicate/ambiguous
  fields, and never mutate caller buffers.

## Package Layout

- **Root (`github.com/greatliontech/provenance`):**
  - `object.go`, `signature.go`: Raw git-core commit (`gpgsig` / `gpgsig-sha256`)
    and annotated-tag payload splitting, armor extraction, and multi-signature
    candidate splitting.
  - `trustedroot.go`: Sigstore TUF `trusted_root.json` v0.1/v0.2 parser with
    raw-byte SHA-256 pinning (`TrustedRoot.Digest`), Fulcio CA chains, Rekor
    transparency logs, CT logs, and RFC 3161 timestamp authorities.
  - `cms.go`: Pure-Go CMS/PKCS#7 `SignedData` parser, ESSCertIDv2 validation,
    detached signature verification, generic CMS attribute decoding, and
    RFC 3161 `TimeStampResp`/`TSTInfo` verification.
  - `rekor.go`, `checkpoint.go`: Embedded Rekor OID unsigned-attribute
    extraction, Rekor v1/v2 transparency-log protobuf wire decoding, RFC 6962
    Merkle inclusion verification, signed entry timestamps (SET over RFC 8785
    JCS), and Rekor v1/v2 signed-note checkpoint verification.
  - `sct.go`: RFC 6962 Certificate Transparency precertificate TBSCertificate
    reconstruction (stripping the SCT extension and applying issuer overrides)
    and TLS-serialized SCT list signature verification.
  - `identity.go`: Fulcio OIDC issuer (v1/v2) and subject (SAN/OtherName)
    extraction plus exact, `glob`, and `regexp` policy compilation.
  - `crypto_sig.go`: Unified ECDSA/Ed25519/RSA (PKCS#1 v1.5 and PSS) signature
    verification with key-size and digest enforcement.
  - `pinned.go`: OpenPGP (RFC 9580), OpenSSH `SSHSIG` (including FIDO `sk-*`
    user-presence checks), and PKIX `PUBLIC KEY` parsing and verification.
  - `verify.go`, `image.go`, `policy.go`, `embedded.go`: Top-level verification
    entry points (`Verify`, `VerifyPinned`, `VerifyObject`, `VerifyImage`,
    `VerifyImagePinned`, `VerifyImageCarriers`, `HasEmbeddedRekor`,
    `HasImageTime`).
- **`internal/jcs`:** Pure-Go RFC 8785 JSON Canonicalization Scheme (JCS)
  encoder supporting strict duplicate-key detection, UTF-16 code-unit property
  sorting, and ECMAScript number formatting.
- **`provtest`:** Pure-Go synthetic test-fixture builder (Fulcio CA, embedded
  CT log, Rekor log signing entry timestamps and checkpoints, RFC 3161 TSA,
  OpenPGP/SSH/PKIX signers) spelled independently of root verifier constants.
- **`internal/difftest` (separate Go module):** Differential property tests
  comparing `provenance` and `internal/jcs` against upstream `sigstore-go`,
  `sigstore`, `gitsign`, `smimesign`, `rekor`, `rekor-tiles/v2`, and
  `cyberphone/json-canonicalization` without polluting the root `go.mod`.

## Verification Flow

```text
Git Object (Commit / Tag)                   OCI Image Carrier (Bundle v0.3 / SimpleSigning)
         │                                                      │
         ▼                                                      ▼
Split payload + candidate signatures               Parse carrier JSON + manifest digest
         │                                                      │
   ┌─────┴───────────────┐                                ┌─────┴───────────────┐
   ▼                     ▼                                ▼                     ▼
Sigstore CMS        Pinned Key                       Sigstore Keyless      Pinned PKIX
(Fulcio chain +     (OpenPGP / SSHSIG                (Fulcio chain +       (DSSE PAE or
 embedded Rekor +    with FIDO UP)                    Rekor v1/v2 + SET/    SimpleSigning
 CT SCT + OIDC)                                       checkpoint/RFC 3161 + payload sig)
                                                      CT SCT + OIDC)
   └─────┬───────────────┘                                └─────┬───────────────┘
         ▼                                                      ▼
Existential Policy Evaluation (`VerifyObject` / `VerifyImageCarriers`) -> *Result
```
