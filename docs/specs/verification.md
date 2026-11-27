# provenance — offline provenance verification of git objects and images

provenance verifies that a git commit or annotated tag, or an OCI image
manifest, was signed by an identity or pinned key a caller's policy
accepts, fully offline. For sigstore keyless signatures on git objects
as gitsign produces them — a CMS signature over the raw object bytes, a
short-lived Fulcio certificate carrying the signer's OIDC identity, and
a Rekor transparency-log inclusion proof embedded in the signature
itself — and on images as cosign produces them — the certificate and
proof carried beside a signature over a payload naming the manifest
digest — trust is anchored solely in a pinned trusted-root file supplied
by the caller. For pinned-key signatures — OpenPGP or SSH on git
objects, PKIX public keys on image carriers — trust is anchored solely
in the public keys supplied by the caller. What a verified identity or
key is *for* — which subjects a consumer requires, what gets recorded
where — is the consumer's contract, not this library's.

**raw object bytes** (term): The git-core content of a commit or
annotated tag object — the bytes after the `<type> <len>\0` header, as
git hashes and transports them. A re-encode through any library's object
structs is not raw: signatures are computed over exact bytes, and only
exact bytes can verify.

**trusted root** (term): A sigstore TUF trusted-root JSON document —
the Fulcio certificate authorities, the Rekor transparency-log keys,
the certificate-transparency log keys, and the timestamp authorities —
loaded from bytes the caller pins. It is the sole trust anchor for
sigstore keyless verification; nothing else is consulted. Git-object
verification consults the authorities, the transparency-log keys, and
the certificate-transparency log keys; image verification consults all
four (Image signatures).

**embedded transparency proof** (term): The Rekor
`TransparencyLogEntry`, carried as an unsigned attribute
(OID 1.3.6.1.4.1.57264.3.1) of the CMS signature — the shape gitsign
produces in its offline Rekor mode. Signatures made in gitsign's default
online mode carry no such attribute; their log entries are a legacy
construct that cannot be re-verified offline, so such signatures are
unverifiable to this library by design, not by omission.

**identity policy** (term): The caller's statement of who may sign
keyless: an OIDC issuer and a certificate SAN, each given as exactly one
of an exact string, a full-match regular expression, or a full-input
glob pattern (`/`-separated component semantics: `*` and `?` within a
component, `**` written as a complete component matching zero or more
components, character classes and alternatives, backslash quoting).

**verified identity** (term): The proven outcome of a successful
sigstore keyless verification: the certificate SAN that matched policy,
the OIDC issuer, the leaf certificate's SHA-256 fingerprint, the digest
of the trusted root verified against, and — when transparency was
required — the Rekor log index and integration time; for an image, the
digest verified as well.

**provenance policy** (term): A caller's combined statement of accepted
signers for existential evaluation across attached git signatures or
image carriers: zero or more identity policies paired with a pinned
trusted root, and zero or more pinned public keys, with at least one
identity policy or pinned key present.

## Verification

**REQ-verify-offline** (invariant): Verification MUST complete without
network access: certificate chains verify against the pinned trusted
root's Fulcio authorities, transparency proofs verify against the pinned
root's log keys, pinned-key signatures verify against caller-supplied
public keys, and no service — Rekor, TUF, or any other — is ever
queried.

**REQ-verify-raw-bytes** (invariant): Verification MUST consume raw
object bytes and split them with git-core-faithful parsing; a payload
reconstructed from a decoded object structure is rejected territory —
any normalization would verify bytes the origin never signed. A tag
in whose headers a third `gpgsig` or `gpgsig-sha256` header follows
two such header blocks, each ended by a line that neither continues
it nor opens with `gpgsig`, is one whose reading git leaves
undefined, and fails verification.

**REQ-verify-signature-extraction** (behavior): The signature MUST be
taken from the location that signs the form of the bytes in hand, per
git's hash-function-transition rules: for a commit, the header matching
the caller-stated object format (`gpgsig` signs the SHA-1 form,
`gpgsig-sha256` the SHA-256 form); for a tag, the in-body trailer in
either format — a tag's `gpgsig`/`gpgsig-sha256` headers carry
signatures over the *alternate*-form bytes and are never selected. An
object carrying no signature at its form's location fails verification:
selecting a cross-form signature would verify bytes other than the ones
in hand.

**REQ-verify-object-formats** (behavior): Both git object formats,
SHA-1 and SHA-256, MUST verify through the same contract; the object
format is caller-stated input, never inferred from the bytes.

**REQ-verify-cert-chain** (behavior): The CMS signature MUST verify as a
detached signature over the split payload against a certificate chain
ending in the pinned trusted root's Fulcio authorities; an invalid
chain, an empty certificate set, an invalid signature, or a signer
certificate mismatch each fail verification.

**REQ-verify-signed-time** (invariant): With transparency required, the
leaf MUST be judged at the entry's integrated time, which the signed
entry timestamp binds to this signature: its chain valid at that time
within the authority's validity window and its signed certificate
timestamp verified against the pinned root's certificate-transparency
log keys — never at the time of verification, and never at a time the
certificate asserts of itself. Without transparency required,
verification is certificate-only: the chain is verified at a time the
certificate asserts of itself, which proves nothing about when its key
was live, and the identity read — no signed time exists at which the
short-lived leaf could be judged, which is what a caller accepts by not
requiring transparency.

**REQ-verify-embedded-rekor** (behavior): When the caller requires
transparency, the proof MUST be decoded from the signature's embedded
unsigned attribute, bound to this signature — the reconstructed
log-entry body commits to the signed message digest, the signature
bytes, and the leaf certificate — its signed entry timestamp verified
against the pinned root's log keys, its inclusion proof walked to
the root hash the entry states, and its checkpoint judged by the
pinned log the entry's log identifier selects: a signed note in the
log's name — a Rekor v1 checkpoint's origin is that name and a tree
identifier, a Rekor v2 checkpoint's origin the host of the pinned
log's base URL, so a root naming that log without one admits no v2
entry — signed by the log's key under either generation's key-hint
convention, other signers on the note passed over, its root hash
the proof's and its size the proof's tree size. The signed entry
timestamp is the log's promise to include the entry, the checkpoint
its witness that it did under a tree state it signed; an entry
carrying no checkpoint, or one another key signed or naming another
origin, root or size, fails. A signature carrying no embedded proof
is unverifiable and fails. Whether
transparency is required is the caller's policy, stated per call;
without it, verification is certificate-only and the verified identity
carries no log entry.

**REQ-verify-identity-match** (behavior): The verified identity MUST
match policy on both axes: the OIDC issuer from the Fulcio certificate
extension matches the policy's issuer, and at least one certificate SAN
— URI, email, DNS, IP, or the Fulcio OtherName — matches the policy's
subject; regex and glob matching span the entire value, since a
substring match on an identity is a policy bypass.

**REQ-verify-policy-shape** (invariant): An identity policy naming
none or more than one of an axis's pattern kinds, or carrying a regex
or glob that does not compile, and a provenance policy naming neither
valid identities (with an initialized trusted root) nor initialized
pinned keys, MUST be rejected before any verification: an unusable
policy never silently passes a subject.

**REQ-verify-fail-closed** (invariant): Every failure — unsigned object,
malformed signature, invalid chain, missing or unverifiable transparency
proof, identity mismatch, unpinned key, unusable policy or trusted root
— MUST yield an error and no verified outcome; there is no partial
success.

**REQ-verify-multi-object** (behavior): Existential verification of a
git object against a provenance policy MUST evaluate the signatures
attached at the object form's location — across multiple headers or
concatenated armored blocks on a commit, or contiguous trailing armored
blocks on an annotated tag — and succeed on the first signature that
cryptographically verifies over the exact signed payload and satisfies
an accepted identity policy or pinned key. Stale, malformed, expired,
wrong-kind, or unaccepted co-signatures do not poison a valid match;
when no attached signature satisfies policy, verification fails closed.

## Pinned-key signatures

Git signs with more than gitsign, and OCI images sign with more than
keyless Fulcio: an OpenPGP signature or an SSH signature stands in a git
header or in-body trailer, and a PKIX public key signs an image carrier,
verifiable offline without sigstore against keys the caller pins. What
such a signature proves is that a holder of a pinned key signed the
artifact; no transparency proof and no timestamp binds a time to it, so
the library reports no signed time for it and the caller's policy
carries that knowledge.

**pinned key** (term): A public key the caller hands in for a
verification: an OpenPGP public key or an SSH public key for git
objects, or a PKIX public key for OCI image carriers, verified against
directly, never looked up.

**REQ-verify-signature-kind** (behavior): The label of a git signature's
armor header line — the `-----BEGIN <label>-----` line that opens
gitsign's PEM, OpenPGP's ASCII armor and the SSH signature armor
alike — MUST select its verifier: `SIGNED MESSAGE` is gitsign's CMS
signature, verified as this document states above; `PGP SIGNATURE` an
OpenPGP signature; `SSH SIGNATURE` an SSH signature. A single-signature
verification's input is exactly one armored block: it begins with its
header line, ends with the matching footer line with nothing but ASCII
whitespace after it, and holds no other header or footer line. Any other
label — `PGP MESSAGE` included, a legacy spelling of an OpenPGP detached
signature that git admits and no current producer writes — a signature
that is not one such block, and a body that does not decode as its
kind's armor and format state, fail closed.

**REQ-verify-pinned-key** (behavior): An OpenPGP or SSH signature on a
git object MUST verify against the caller's pinned keys and no other —
the signing key identified among them by fingerprint, the signature
verifying over the same raw object bytes REQ-verify-raw-bytes names, the
object format the caller states — offline and without transparency, a
verification the caller cannot request with transparency required.
The verified outcome names the key's kind and fingerprint in place of
a Fulcio identity, and every failure — no pinned key of the
signature's kind, a signature by an unpinned key, a signature that
does not verify — fails closed as REQ-verify-fail-closed says. An SSH
signature is OpenSSH's signature envelope in the `git` namespace,
version 1, its hash sha256 or sha512, its reserved field ignored,
the signed blob carrying it empty as OpenSSH verifies; decoded
strictly — no armor header lines, no bytes beside the envelope,
none after the signature blob but a FIDO key's flags and counter,
asserting user presence — and never in the SHA-1 RSA form; a pinned
SSH key is one OpenSSH public key line naming no certificate, no
DSA key and no RSA key under 1024 bits. An OpenPGP signature is one
binary-mode detached signature packet — a text-mode one, verified over a
canonical form of the payload rather than its bytes, is refused, as are
bytes after the packet — under a hash the library admits for messages,
SHA-1 and MD5 refused, made by a pinned key's primary key or one of
its signing subkeys and named by the primary key's fingerprint, and
judged at its own creation time — the signing key created by then
and not expired at it by its latest self-signature, whenever that
was made, that self-signature's and a subkey binding's own lifetime
not lapsed by then, neither it, its primary key nor the primary
identity revoked at it, a hard revocation (no reason, compromise, a
reason unknown) counting against every signature and a soft one
(superseded, retired) from its own time, as RFC 9580 reads them —
so a verdict never changes with the clock and expiry and revocation
reach the caller by unpinning alone; a critical notation on the
signature, the self-signature, the binding or its back-signature
fails it, as RFC 9580 has an unknown critical subpacket fail; a
key signs by what its self-signature's key flags state, one stating
none signing nothing; a third party's certification — a signature
of a certification type — in a form the library cannot read is
passed over in a pinned key's block, and nothing else unreadable is,
there or in a signature body — a block's body lines, those after
the blank line ending its armor headers and before its footer line,
read as written, one with a blank edge (which the armor decoder
would trim, an indented footer or checksum line ending the block
where it stands and passing over what follows) unreadable, a
second armor header line however indented (which the decoder would
land on, seeking the next header line once a line reads as no
header line, and pass over the lines between) and an armor header
line without its colon (which the decoder would read as the
headers' end) unreadable, the
header lines' edges and the blank line the decoder's to trim as RFC
4880 has them; the armor checksum, optional under RFC 9580, is not
judged. A pinned OpenPGP key is one armored public key block holding one
key and no private material, its line ends LF or CRLF. A pinned PKIX key
is one PEM `PUBLIC KEY` block without armor headers encoding an ECDSA
(P-256, P-384, or P-521), Ed25519, or RSA (at least 2048 bits)
SubjectPublicKeyInfo, named by `"sha256:<hex>"` of its canonical DER
SubjectPublicKeyInfo bytes.

## Trusted root

**REQ-root-pinned-bytes** (behavior): The trusted root MUST be loaded
from caller-supplied bytes with no refresh, and its digest computed over
those exact raw bytes before parsing — a parse round-trip is not
canonical, so only the raw bytes are a stable identity — with the digest
carried into every verified identity produced against it.

## Image signatures

**image signature** (term): A sigstore keyless or PKIX pinned-key
signature over an OCI manifest or index digest, in one of the two
carriers cosign produces, taken as bytes the caller fetched.

**sigstore bundle** (term): A sigstore bundle of media type
`application/vnd.dev.sigstore.bundle.v0.3+json` — the version the
library reads — whose content is a DSSE envelope carrying exactly one
signature over an in-toto v1 Statement, the digest signed in a
subject's `digest` map under its algorithm, the predicate type
`https://sigstore.dev/cosign/sign/v1`, and as verification material, for
keyless verification, the Fulcio leaf certificate, exactly one
transparency-log entry — a keyless bundle without one, or with several,
is not this carrier — and any RFC 3161 timestamps; or, for pinned-key
verification, a public-key identifier without a certificate.

**simple-signing envelope** (term): A payload of media type
`application/vnd.dev.cosign.simplesigning.v1+json` — the layer's, which
the library cannot see; its in-band marker, `critical.type` being
`cosign container image signature`, is what the library checks —
naming the digest signed at `critical.image.docker-manifest-digest`,
with the signature over the payload bytes and, for keyless verification,
the Fulcio leaf certificate and the Rekor bundle — the signed entry
timestamp with the entry's body, log index, log identifier, and
integrated time — as cosign's legacy carrier annotates a signature
layer, a certificate chain and an RFC 3161 timestamp annotated or not;
or, for pinned-key verification, no certificate and no chain.

**signed time** (term): A time bound to a signature by a key in the
trusted root: a transparency entry's integrated time, which its signed
entry timestamp binds, or an RFC 3161 timestamp over the signature from
a pinned timestamp authority. A Rekor v2 entry carries an inclusion
proof under a signed checkpoint and no entry timestamp; its time is a
timestamp's.

**REQ-image-carriers** (wire): The library MUST accept exactly the two
carriers, a sigstore bundle and a simple-signing envelope; any other
carrier, or one missing a part its term names as required, fails
verification.

**REQ-image-digest-binding** (invariant): The digest in hand MUST be
the digest the signed content names — one of the statement's subjects
for a bundle, the payload's manifest digest for a simple-signing
envelope — the algorithm compared exactly and the digest as decoded
bytes, after the signature has verified over the carried bytes: the
DSSE pre-authentication encoding of the carried statement for a bundle,
the carried payload for an envelope. The payload is never regenerated
from the digest in hand — a regenerated payload would verify bytes the
signer never signed, as REQ-verify-raw-bytes holds for git objects —
and a signature whose content names another digest, or none, fails.

**REQ-image-offline-verification** (behavior): A keyless image signature
MUST verify as a git object does (REQ-verify-offline), fully offline
against the pinned trusted root. The leaf's chain verifies against
the root's Fulcio authorities, and its signed certificate timestamp
against the root's certificate-transparency log keys. The
transparency entry verifies against the root's log keys, the key
selected by the entry's log identifier and valid at the signed time
as the root states its validity: for a bundle, the inclusion proof
under its checkpoint, the checkpoint judged as
REQ-verify-embedded-rekor judges a git object's, and, where carried,
the signed entry timestamp; for a simple-signing
envelope, the signed entry timestamp over an entry body reconstructed
from the payload digest, the signature bytes, and the leaf, as
REQ-verify-embedded-rekor binds a git object's proof. Every RFC 3161
timestamp carried verifies against a pinned authority — every one,
deliberately: a timestamp no pinned authority verifies fails the
carrier even where the entry alone would supply the signed time. The
leaf's identity matches the caller's policy on both axes
(REQ-verify-identity-match). Every failure yields an error and no
verified identity (REQ-verify-fail-closed).

**REQ-image-time-source** (invariant): A Fulcio leaf is short-lived, so
its validity MUST be judged at a signed time — never at the time of
verification, and never at a time the carrier asserts unsigned. A
carrier with no signed time has no time at which its certificate can
be judged, is unverifiable, and fails. A timestamp supplies the time
an entry without an entry timestamp cannot; it never stands in for
the entry: transparency is not a per-call choice for a keyless image
signature as it is for a git object, and a carrier with a timestamp
and no entry is not a carrier at all (REQ-image-carriers).

**REQ-image-verified-identity** (behavior): A verified keyless image
signature MUST yield the verified identity with the digest verified and,
as its integration time, the signed time the leaf was judged at — an
integrated time nothing signs is never recorded as proven — so a
consumer records exactly what was proven and against what.

**REQ-image-pinned-key** (behavior): A key-signed image carrier MUST
verify offline and without transparency against the caller's pinned PKIX
public keys and no other: the signature verifies over the carried DSSE
pre-authentication encoding or simple-signing payload bytes against a
pinned PKIX key before the signed digest binding is checked
(REQ-image-digest-binding), yielding the verified key's kind,
fingerprint, and canonical verified digest. A certificate-carrying
carrier fails with the signature-kind mismatch error; a carrier that no
pinned PKIX key verifies fails closed under REQ-verify-fail-closed.

**REQ-image-multi-carrier** (behavior): Existential verification of an
OCI image digest across a sequence of carriers against a provenance
policy MUST evaluate each carrier in order — keyless carriers against
the policy's identities and trusted root, key-signed carriers against
the policy's pinned PKIX keys — and succeed on the first carrier that
cryptographically verifies over the digest and satisfies policy.
Unrelated, malformed, expired, wrong-digest, or unaccepted carriers
do not poison a valid match; an empty carrier list or a list in which
no carrier satisfies policy fails closed.

## Detection

**REQ-detect-embedded** (behavior): The library MUST expose a detection
predicate reporting whether a signed object carries an embedded
transparency proof, without establishing any trust — consumers route on
it to produce precise unverifiable-versus-invalid diagnostics — and the
predicate fails on unsigned or structurally malformed objects rather
than answering false.

**REQ-detect-image-time** (behavior): The library MUST expose the same
predicate for a keyless image carrier: whether it carries the material a
signed time would come from — an entry with an entry timestamp, or an
RFC 3161 timestamp — without verifying any of it, so a consumer
distinguishes an unverifiable carrier from an invalid one; the
predicate fails on a carrier that is neither shape rather than
answering false.
