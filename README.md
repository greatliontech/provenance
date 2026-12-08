# provenance

Pure-Go, strictly offline provenance verification for git objects and OCI
images.

[![Go Reference](https://pkg.go.dev/badge/github.com/greatliontech/provenance.svg)](https://pkg.go.dev/github.com/greatliontech/provenance)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

## Features

- **Sigstore keyless verification (offline):**
  - Git commits (`gpgsig` / `gpgsig-sha256`) and annotated tags signed with
    detached CMS/PKCS#7 signatures (`gitsign`), including embedded Rekor
    transparency proofs (`OID 1.3.6.1.4.1.57264.3.1`), Fulcio OIDC issuer and
    SAN extraction, `exact`/`glob`/`regexp` identity matching, and RFC 6962
    Certificate Transparency precertificate SCT verification judged at signed
    time.
  - OCI image manifests and indexes signed with Sigstore Bundle v0.3
    (`application/vnd.dev.sigstore.bundle.v0.3+json`) DSSE envelopes or legacy
    cosign simple-signing envelopes, verifying Rekor v1 and Rekor v2 inclusion
    proofs, RFC 8785 JCS signed entry timestamps, signed-note checkpoints, and
    RFC 3161 signed timestamps.
  - Caller-pinned `trusted_root.json` (v0.1 and v0.2) anchored by its raw
    SHA-256 digest (`TrustedRoot.Digest`).
- **Pinned-key verification:**
  - OpenPGP (`PGP SIGNATURE`, RFC 9580) and OpenSSH (`SSH SIGNATURE`, including
    FIDO `sk-*` hardware keys with mandatory user presence) for git objects.
  - PKIX (`PUBLIC KEY`) for OCI image bundles and simple-signing envelopes.
- **Existential policy evaluation:**
  - `VerifyObject` and `VerifyImageCarriers` evaluate multi-signature git
    objects and multi-carrier OCI artifacts against a combined `Policy` of
    Sigstore identities and pinned keys, succeeding on the first
    cryptographically valid match and failing closed otherwise.
- **Zero SDK bloat and zero network I/O:**
  - No `sigstore`, `cosign`, `gitsign`, `rekor`, `protobuf`, `go-git`, or cloud
    SDK runtime dependencies.

## Installation

```sh
go get github.com/greatliontech/provenance
```

## Quick Start

### Pinned-Key Git Commit Verification

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/greatliontech/provenance"
)

func main() {
	key, err := provenance.ParsePinnedKey(provenance.SSH, pubKeyText)
	if err != nil {
		log.Fatal(err)
	}

	policy := provenance.Policy{
		Keys: []provenance.PinnedKey{key},
	}

	obj := provenance.Object{
		Kind:   provenance.Commit,
		Format: provenance.SHA1,
		Raw:    rawCommitBytes,
	}

	res, err := provenance.VerifyObject(context.Background(), obj, policy)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("verified %s key %s\n", res.Key.Kind, res.Key.Fingerprint)
}
```

### Sigstore Keyless OCI Image Verification

```go
root, err := provenance.ParseTrustedRoot(trustedRootJSON)
if err != nil {
	log.Fatal(err)
}

policy := provenance.Policy{
	TrustedRoot: root,
	Identities: []provenance.Identity{{
		Issuer:      "https://token.actions.githubusercontent.com",
		SubjectGlob: "https://github.com/org/repo/.github/workflows/release.yaml@refs/tags/*",
	}},
}

res, err := provenance.VerifyImageCarriers(
	context.Background(),
	"sha256:...",
	[]provenance.ImageCarrier{provenance.SigstoreBundle{JSON: bundleBytes}},
	policy,
)
if err != nil {
	log.Fatal(err)
}
fmt.Printf("verified %s (root %s)\n", res.Identity.Subject, res.Identity.TrustedRootDigest)
```

## Documentation

- **Authoritative specification:** [`docs/specs/verification.md`](docs/specs/verification.md)
- **Architecture:** [`docs/architecture.md`](docs/architecture.md)
- **Contributing:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Security policy:** [`SECURITY.md`](SECURITY.md)

## License

Apache-2.0. See [`LICENSE`](LICENSE).
