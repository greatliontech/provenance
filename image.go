package provenance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ImageCarrier is one of the two carriers cosign produces for a
// signature over an OCI manifest or index digest (verification.md,
// Image signatures): a SigstoreBundle or a SimpleSigningEnvelope, as
// bytes the caller fetched.
type ImageCarrier interface {
	hasSignedTimeMaterial() (bool, error)
}

// SigstoreBundle is a Sigstore bundle of version 0.3
// ("application/vnd.dev.sigstore.bundle.v0.3+json"): a DSSE envelope
// with one signature over an in-toto v1 statement naming the digest as
// a subject under the cosign sign predicate type, paired with either a
// Fulcio leaf certificate + transparency-log entry (keyless) or a
// public-key identifier (pinned-key).
type SigstoreBundle struct {
	JSON []byte
}

// SimpleSigningEnvelope is cosign's legacy simple-signing carrier: the
// layer payload ("application/vnd.dev.cosign.simplesigning.v1+json")
// and its manifest annotations.
type SimpleSigningEnvelope struct {
	Payload          []byte
	Signature        string
	Certificate      string
	Chain            string
	RekorBundle      string
	RFC3161Timestamp string
}

const (
	bundleMediaType03       = "application/vnd.dev.sigstore.bundle.v0.3+json"
	inTotoPayloadType       = "application/vnd.in-toto+json"
	inTotoStatementV1       = "https://in-toto.io/Statement/v1"
	cosignSignPredicateType = "https://sigstore.dev/cosign/sign/v1"
	simpleSigningType       = "cosign container image signature"
	maxBundleTimestamps     = 32
)

type sigstoreBundleJSON struct {
	MediaType            string                        `json:"mediaType"`
	VerificationMaterial *bundleVerificationMaterialJS `json:"verificationMaterial"`
	DSSEEnvelope         *bundleDSSEEnvelopeJS         `json:"dsseEnvelope"`
}

type bundleVerificationMaterialJS struct {
	Certificate               *certBytesJSON         `json:"certificate"`
	X509CertificateChain      *certChainJSON         `json:"x509CertificateChain"`
	PublicKey                 *bundlePublicKeyIDJS   `json:"publicKey"`
	TlogEntries               []bundleTLogEntryJSON  `json:"tlogEntries"`
	TimestampVerificationData *bundleTimestampDataJS `json:"timestampVerificationData"`
}

type bundlePublicKeyIDJS struct {
	Hint string `json:"hint"`
}

type bundleTimestampDataJS struct {
	Rfc3161Timestamps []bundleRFC3161TimestampJS `json:"rfc3161Timestamps"`
}

type bundleRFC3161TimestampJS struct {
	SignedTimestamp string `json:"signedTimestamp"`
}

type bundleDSSEEnvelopeJS struct {
	Payload     string                  `json:"payload"`
	PayloadType string                  `json:"payloadType"`
	Signatures  []bundleDSSESignatureJS `json:"signatures"`
}

type bundleDSSESignatureJS struct {
	Sig   string `json:"sig"`
	KeyID string `json:"keyid"`
}

type inTotoStatementJSON struct {
	Type          string              `json:"_type"`
	Subject       []inTotoSubjectJSON `json:"subject"`
	PredicateType string              `json:"predicateType"`
	Predicate     map[string]any      `json:"predicate"`
}

type inTotoSubjectJSON struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type simpleSigningPayloadJSON struct {
	Critical struct {
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
}

type cosignRekorBundleJSON struct {
	SignedEntryTimestamp []byte `json:"SignedEntryTimestamp"`
	Payload              struct {
		Body           any    `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogIndex       int64  `json:"logIndex"`
		LogID          string `json:"logID"`
	} `json:"Payload"`
}

type cosignRFC3161AnnotationJSON struct {
	SignedRFC3161Timestamp []byte `json:"SignedRFC3161Timestamp"`
}

// VerifyImage verifies a sigstore keyless image signature over digest
// ("<algorithm>:<hex>") against id and tr, fully offline
// (REQ-image-offline-verification).
func VerifyImage(ctx context.Context, digest string, carrier ImageCarrier, id Identity, tr *TrustedRoot) (*VerifiedIdentity, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	alg, sum, err := parseDigest(digest)
	if err != nil {
		return nil, err
	}
	cid, err := id.compile()
	if err != nil {
		return nil, err
	}
	if !tr.valid() {
		return nil, errors.New("provenance: nil or uninitialized trusted root")
	}
	carrier, err = carrierValue(carrier)
	if err != nil {
		return nil, err
	}
	leaf, signedTime, logIndex, err := verifyKeylessCarrier(ctx, carrier, alg, sum, tr)
	if err != nil {
		return nil, err
	}
	subject, issuer, err := cid.match(leaf)
	if err != nil {
		return nil, err
	}
	return &VerifiedIdentity{
		Subject:             subject,
		Issuer:              issuer,
		CertFingerprint:     certFingerprint(leaf),
		RekorLogIndex:       logIndex,
		RekorIntegratedTime: signedTime.Unix(),
		TrustedRootDigest:   tr.digest,
		Digest:              alg + ":" + hex.EncodeToString(sum),
	}, nil
}

func verifyKeylessCarrier(ctx context.Context, carrier ImageCarrier, alg string, sum []byte, tr *TrustedRoot) (*x509.Certificate, time.Time, int64, error) {
	switch c := carrier.(type) {
	case SigstoreBundle:
		return verifyBundle(ctx, c, alg, sum, tr)
	case SimpleSigningEnvelope:
		return verifyEnvelope(ctx, c, alg, sum, tr)
	default:
		return nil, time.Time{}, 0, fmt.Errorf("provenance: image carrier %T is neither a sigstore bundle nor a simple-signing envelope", carrier)
	}
}

// HasImageTime reports whether a keyless image carrier holds the
// material a signed time would come from — a transparency entry with a
// signed entry timestamp, or an RFC 3161 timestamp — verifying none of
// it (REQ-detect-image-time).
func HasImageTime(carrier ImageCarrier) (bool, error) {
	carrier, err := carrierValue(carrier)
	if err != nil {
		return false, err
	}
	return carrier.hasSignedTimeMaterial()
}

func carrierValue(carrier ImageCarrier) (ImageCarrier, error) {
	switch c := carrier.(type) {
	case SigstoreBundle, SimpleSigningEnvelope:
		return c, nil
	case *SigstoreBundle:
		if c == nil {
			return nil, errors.New("provenance: nil image carrier")
		}
		return *c, nil
	case *SimpleSigningEnvelope:
		if c == nil {
			return nil, errors.New("provenance: nil image carrier")
		}
		return *c, nil
	case nil:
		return nil, errors.New("provenance: nil image carrier")
	}
	return nil, fmt.Errorf("provenance: image carrier %T is neither a sigstore bundle nor a simple-signing envelope", carrier)
}

func (b SigstoreBundle) hasSignedTimeMaterial() (bool, error) {
	sb, err := parseBundleJSON(b.JSON)
	if err != nil {
		return false, err
	}
	if sb.DSSEEnvelope == nil {
		return false, errors.New("provenance: bundle content is not a DSSE envelope")
	}
	vm := sb.VerificationMaterial
	if vm == nil {
		return false, errors.New("provenance: bundle missing verificationMaterial")
	}
	if vm.PublicKey != nil && (vm.Certificate != nil || vm.X509CertificateChain != nil) {
		return false, errors.New("provenance: bundle verificationMaterial sets both publicKey and certificate material")
	}
	if vm.PublicKey != nil {
		return false, fmt.Errorf("%w: bundle carries a public key, not a keyless certificate", ErrSignatureKind)
	}
	if vm.Certificate != nil && vm.X509CertificateChain != nil {
		return false, errors.New("provenance: bundle verificationMaterial sets both certificate and x509CertificateChain")
	}
	hasCert := (vm.Certificate != nil && strings.TrimSpace(vm.Certificate.RawBytes) != "") ||
		(vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) > 0 && strings.TrimSpace(vm.X509CertificateChain.Certificates[0].RawBytes) != "")
	if !hasCert {
		return false, errors.New("provenance: bundle carries no leaf certificate")
	}
	for _, e := range vm.TlogEntries {
		if e.InclusionPromise != nil && e.InclusionPromise.SignedEntryTimestamp != "" {
			raw, err := base64.StdEncoding.DecodeString(e.InclusionPromise.SignedEntryTimestamp)
			if err != nil {
				return false, fmt.Errorf("provenance: bundle log entries: %w", err)
			}
			if len(raw) > 0 {
				return true, nil
			}
		}
	}
	if vm.TimestampVerificationData != nil {
		for _, ts := range vm.TimestampVerificationData.Rfc3161Timestamps {
			raw, err := base64.StdEncoding.DecodeString(ts.SignedTimestamp)
			if err != nil {
				return false, fmt.Errorf("provenance: bundle timestamps: %w", err)
			}
			if len(raw) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

func (e SimpleSigningEnvelope) hasSignedTimeMaterial() (bool, error) {
	if len(e.Payload) > 0 && e.Signature != "" && e.Certificate == "" && e.Chain == "" {
		return false, fmt.Errorf("%w: simple-signing envelope carries no certificate, not a keyless carrier", ErrSignatureKind)
	}
	if len(e.Payload) == 0 || e.Signature == "" || e.Certificate == "" {
		return false, errors.New("provenance: simple-signing envelope without a payload, a signature and a certificate is not a carrier")
	}
	return strings.TrimSpace(e.RekorBundle) != "" || strings.TrimSpace(e.RFC3161Timestamp) != "", nil
}

func parseDigest(digest string) (alg string, sum []byte, err error) {
	alg, h, ok := strings.Cut(digest, ":")
	if !ok || alg == "" || h == "" {
		return "", nil, fmt.Errorf("provenance: digest %q is not <algorithm>:<hex>", digest)
	}
	sum, err = hex.DecodeString(h)
	if err != nil || len(sum) == 0 {
		return "", nil, fmt.Errorf("provenance: digest %q: not hex", digest)
	}
	return alg, sum, nil
}

func parseBundleJSON(raw []byte) (*sigstoreBundleJSON, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var sb sigstoreBundleJSON
	if err := dec.Decode(&sb); err != nil {
		return nil, fmt.Errorf("provenance: bundle: %w", err)
	}
	if tok, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("provenance: bundle: trailing token %v (%v)", tok, err)
	}
	if sb.MediaType != bundleMediaType03 {
		return nil, fmt.Errorf("provenance: bundle media type %q is not %q", sb.MediaType, bundleMediaType03)
	}
	return &sb, nil
}

func dssePAE(payloadType string, payload []byte) []byte {
	var out bytes.Buffer
	out.Grow(16 + len(payloadType) + len(payload))
	out.WriteString("DSSEv1 ")
	out.WriteString(strconv.Itoa(len(payloadType)))
	out.WriteByte(' ')
	out.WriteString(payloadType)
	out.WriteByte(' ')
	out.WriteString(strconv.Itoa(len(payload)))
	out.WriteByte(' ')
	out.Write(payload)
	return out.Bytes()
}

func extractDSSEEnvelope(sb *sigstoreBundleJSON) (payload, pae, sig []byte, err error) {
	if sb.DSSEEnvelope == nil {
		return nil, nil, nil, errors.New("provenance: bundle content is not a DSSE envelope")
	}
	if sb.DSSEEnvelope.PayloadType != inTotoPayloadType {
		return nil, nil, nil, fmt.Errorf("provenance: bundle DSSE payloadType %q is not %q", sb.DSSEEnvelope.PayloadType, inTotoPayloadType)
	}
	if len(sb.DSSEEnvelope.Signatures) != 1 {
		return nil, nil, nil, fmt.Errorf("provenance: bundle DSSE envelope carries %d signatures, want 1", len(sb.DSSEEnvelope.Signatures))
	}
	payload, err = base64.StdEncoding.DecodeString(sb.DSSEEnvelope.Payload)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("provenance: bundle DSSE payload: %w", err)
	}
	sig, err = base64.StdEncoding.DecodeString(sb.DSSEEnvelope.Signatures[0].Sig)
	if err != nil || len(sig) == 0 {
		return nil, nil, nil, errors.New("provenance: bundle DSSE signature invalid or empty")
	}
	return payload, dssePAE(sb.DSSEEnvelope.PayloadType, payload), sig, nil
}

func verifyStatementDigestAndPredicate(payload []byte, alg string, sum []byte) error {
	var st inTotoStatementJSON
	if err := json.Unmarshal(payload, &st); err != nil {
		return fmt.Errorf("provenance: bundle statement: %w", err)
	}
	if st.Type != inTotoStatementV1 {
		return fmt.Errorf("provenance: bundle statement _type %q is not %q", st.Type, inTotoStatementV1)
	}
	if st.PredicateType != cosignSignPredicateType {
		return fmt.Errorf("provenance: bundle statement predicate is not %s", cosignSignPredicateType)
	}
	matched := false
	for _, subj := range st.Subject {
		hexVal, ok := subj.Digest[alg]
		if !ok || hexVal == "" {
			continue
		}
		dec, err := hex.DecodeString(hexVal)
		if err != nil {
			return fmt.Errorf("provenance: bundle subject digest %q is not hex", hexVal)
		}
		if bytes.Equal(dec, sum) {
			matched = true
		}
	}
	if !matched {
		return fmt.Errorf("provenance: bundle statement names no subject matching %s:%x", alg, sum)
	}
	return nil
}

func extractBundleCerts(vm *bundleVerificationMaterialJS) (leaf *x509.Certificate, extra []*x509.Certificate, err error) {
	if vm == nil {
		return nil, nil, errors.New("provenance: bundle missing verificationMaterial")
	}
	if vm.PublicKey != nil && (vm.Certificate != nil || vm.X509CertificateChain != nil) {
		return nil, nil, errors.New("provenance: bundle verificationMaterial sets both publicKey and certificate material")
	}
	if vm.PublicKey != nil {
		return nil, nil, fmt.Errorf("%w: bundle carries a public key, verified against pinned keys", ErrSignatureKind)
	}
	if vm.Certificate != nil && vm.X509CertificateChain != nil {
		return nil, nil, errors.New("provenance: bundle verificationMaterial sets both certificate and x509CertificateChain")
	}
	if vm.Certificate != nil && vm.Certificate.RawBytes != "" {
		der, err := base64.StdEncoding.DecodeString(vm.Certificate.RawBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("provenance: bundle certificate base64: %w", err)
		}
		leaf, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("provenance: bundle certificate: %w", err)
		}
		return leaf, nil, nil
	}
	if vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) > 0 {
		certs, err := parseCertChainJSON(vm.X509CertificateChain)
		if err != nil {
			return nil, nil, fmt.Errorf("provenance: bundle certificate chain: %w", err)
		}
		return certs[0], certs[1:], nil
	}
	return nil, nil, errors.New("provenance: bundle carries no leaf certificate")
}

func verifyBundle(ctx context.Context, b SigstoreBundle, alg string, sum []byte, tr *TrustedRoot) (leaf *x509.Certificate, signedTime time.Time, logIndex int64, err error) {
	sb, err := parseBundleJSON(b.JSON)
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	return verifyBundleParsed(ctx, sb, alg, sum, tr)
}

func verifyBundleParsed(ctx context.Context, sb *sigstoreBundleJSON, alg string, sum []byte, tr *TrustedRoot) (leaf *x509.Certificate, signedTime time.Time, logIndex int64, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, time.Time{}, 0, err
		}
	}
	dssePayload, paeBytes, dsseSig, err := extractDSSEEnvelope(sb)
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	leaf, extraCerts, err := extractBundleCerts(sb.VerificationMaterial)
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	if len(sb.VerificationMaterial.TlogEntries) != 1 {
		return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle carries %d transparency-log entries, not one: not this carrier", len(sb.VerificationMaterial.TlogEntries))
	}

	// Verify signature over the carried DSSE PAE bytes BEFORE checking
	// the signed digest binding (REQ-image-digest-binding). Rekor v2
	// hashedrekord v0.0.2 prehashes DSSE payloads and therefore signs Ed25519
	// leaves with Ed25519ph (SHA-512).
	var dsseSigHash crypto.Hash
	if kv := sb.VerificationMaterial.TlogEntries[0].KindVersion; kv != nil && kv.Kind == "hashedrekord" && kv.Version == "0.0.2" {
		if _, isEd := leaf.PublicKey.(ed25519.PublicKey); isEd {
			dsseSigHash = crypto.SHA512
		}
	}
	if err := verifyPublicKeySignature(leaf.PublicKey, paeBytes, dsseSig, dsseSigHash, false); err != nil {
		return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle DSSE signature: %w", err)
	}
	if err := verifyStatementDigestAndPredicate(dssePayload, alg, sum); err != nil {
		return nil, time.Time{}, 0, err
	}

	// Every carried RFC 3161 timestamp must verify against a pinned TSA.
	var rawTS [][]byte
	if sb.VerificationMaterial.TimestampVerificationData != nil {
		tsEntries := sb.VerificationMaterial.TimestampVerificationData.Rfc3161Timestamps
		if len(tsEntries) > maxBundleTimestamps {
			return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle carries %d RFC 3161 timestamps, exceeding maximum %d", len(tsEntries), maxBundleTimestamps)
		}
		for _, ts := range tsEntries {
			tb, err := base64.StdEncoding.DecodeString(ts.SignedTimestamp)
			if err != nil {
				return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle timestamp base64: %w", err)
			}
			rawTS = append(rawTS, tb)
		}
	}
	tsaTimes, err := verifyTimestamps(ctx, rawTS, dsseSig, tr)
	if err != nil {
		return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle: %w", err)
	}

	entry, err := sb.VerificationMaterial.TlogEntries[0].toRekorLogEntry()
	if err != nil {
		return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle log entry: %w", err)
	}
	if entry.InclusionProof == nil {
		return nil, time.Time{}, 0, errors.New("provenance: bundle entry carries no inclusion proof")
	}
	logIDHex := hex.EncodeToString(entry.LogID)
	log, ok := tr.rekorLogs[logIDHex]
	if !ok {
		return nil, time.Time{}, 0, errors.New("provenance: bundle entry names a log the root does not")
	}

	var tlogTime time.Time
	isV2 := entry.Kind == "hashedrekord" && entry.Version == "0.0.2"
	if isV2 {
		if entry.LogIndex != entry.InclusionProof.LogIndex {
			return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle Rekor v2 logIndex %d does not match inclusion proof logIndex %d", entry.LogIndex, entry.InclusionProof.LogIndex)
		}
		v2LeafHash, err := verifyBundleRekorV2Entry(entry, paeBytes, dsseSig, leaf)
		if err != nil {
			return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle Rekor v2 body: %w", err)
		}
		if err := verifyMerkleInclusion(entry.InclusionProof.LogIndex, entry.InclusionProof.TreeSize, v2LeafHash, entry.InclusionProof.Hashes, entry.InclusionProof.RootHash); err != nil {
			return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle Rekor v2 inclusion: %w", err)
		}
		// A Rekor v2 entry must carry a Rekor v2 checkpoint (origin without v1 tree suffix).
		originLine, _, _ := strings.Cut(entry.InclusionProof.Checkpoint, "\n")
		if strings.Contains(originLine, " - ") {
			return nil, time.Time{}, 0, errors.New("provenance: Rekor v2 entry carries a v1 checkpoint origin")
		}
	} else {
		if len(entry.SignedEntryTimestamp) > 0 {
			_, tlogTime, err = verifyRekorSET(entry.CanonicalizedBody, entry.IntegratedTime, entry.LogIndex, logIDHex, entry.SignedEntryTimestamp, tr)
			if err != nil {
				return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle SET: %w", err)
			}
		} else if entry.LogIndex != entry.InclusionProof.LogIndex {
			return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle Rekor logIndex %d does not match inclusion proof logIndex %d", entry.LogIndex, entry.InclusionProof.LogIndex)
		}
		v1LeafHash := merkleLeafHash(entry.CanonicalizedBody)
		if err := verifyMerkleInclusion(entry.InclusionProof.LogIndex, entry.InclusionProof.TreeSize, v1LeafHash, entry.InclusionProof.Hashes, entry.InclusionProof.RootHash); err != nil {
			return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle Rekor v1 inclusion: %w", err)
		}
		if err := verifyBundleRekorV1Body(entry, dssePayload, paeBytes, dsseSig, leaf); err != nil {
			return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle Rekor v1 body: %w", err)
		}
	}

	if !tlogTime.IsZero() {
		signedTime = tlogTime
	} else {
		for _, t := range tsaTimes {
			if signedTime.IsZero() || t.Before(signedTime) {
				signedTime = t
			}
		}
	}
	if signedTime.IsZero() {
		return nil, time.Time{}, 0, errors.New("provenance: bundle verified at no signed time: missing signed entry timestamp and RFC 3161 timestamp")
	}

	if log.ValidityPeriodStart.IsZero() {
		return nil, time.Time{}, 0, errors.New("provenance: the root states no validity start for the bundle entry's log key")
	}
	if signedTime.Before(log.ValidityPeriodStart) || (!log.ValidityPeriodEnd.IsZero() && signedTime.After(log.ValidityPeriodEnd)) {
		return nil, time.Time{}, 0, fmt.Errorf("provenance: bundle entry's log key is not valid at the signed time %s", signedTime.UTC().Format(time.RFC3339))
	}

	if err := judgeCheckpoint(entry.InclusionProof.Checkpoint, entry.InclusionProof.RootHash, entry.InclusionProof.TreeSize, log); err != nil {
		return nil, time.Time{}, 0, err
	}
	if err := judgeLeafAt(leaf, extraCerts, signedTime, tr); err != nil {
		return nil, time.Time{}, 0, err
	}
	for _, t := range tsaTimes {
		if !t.Equal(signedTime) {
			if err := judgeLeafAt(leaf, extraCerts, t, tr); err != nil {
				return nil, time.Time{}, 0, err
			}
		}
	}
	return leaf, signedTime, entry.LogIndex, nil
}

func verifyTimestamps(ctx context.Context, ts [][]byte, sig []byte, tr *TrustedRoot) ([]time.Time, error) {
	out := make([]time.Time, 0, len(ts))
	for i, raw := range ts {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if len(tr.timestampAuthorities) == 0 {
			return nil, fmt.Errorf("timestamp %d of %d verifies against no pinned authority: trusted root has no timestamp authorities", i+1, len(ts))
		}
		var errs []error
		verified := false
		var verifiedTime time.Time
		for _, ta := range tr.timestampAuthorities {
			if genTime, err := verifyRFC3161Timestamp(raw, sig, ta, tr); err == nil {
				verified = true
				verifiedTime = genTime
				break
			} else {
				errs = append(errs, err)
			}
		}
		if !verified {
			return nil, fmt.Errorf("timestamp %d of %d verifies against no pinned authority: %w", i+1, len(ts), errors.Join(errs...))
		}
		out = append(out, verifiedTime)
	}
	return out, nil
}

func verifySimpleSigningPayloadDigest(payload []byte, alg string, sum []byte) error {
	var doc simpleSigningPayloadJSON
	if err := json.Unmarshal(payload, &doc); err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	if doc.Critical.Type != simpleSigningType {
		return fmt.Errorf("payload type %q is not %q", doc.Critical.Type, simpleSigningType)
	}
	named := doc.Critical.Image.DockerManifestDigest
	nalg, nsum, err := parseDigest(named)
	if err != nil {
		return fmt.Errorf("payload names no digest: %v", err)
	}
	if nalg != alg || !bytes.Equal(nsum, sum) {
		return fmt.Errorf("payload names %s, not the digest in hand", named)
	}
	return nil
}

func verifyEnvelope(ctx context.Context, e SimpleSigningEnvelope, alg string, sum []byte, tr *TrustedRoot) (leaf *x509.Certificate, signedTime time.Time, logIndex int64, err error) {
	fail := func(format string, a ...any) (*x509.Certificate, time.Time, int64, error) {
		return nil, time.Time{}, 0, fmt.Errorf("provenance: simple-signing envelope: "+format, a...)
	}
	if len(e.Payload) > 0 && e.Signature != "" && e.Certificate == "" && e.Chain == "" {
		return nil, time.Time{}, 0, fmt.Errorf("%w: simple-signing envelope carries no certificate: not this carrier", ErrSignatureKind)
	}
	if len(e.Payload) == 0 || e.Signature == "" || e.Certificate == "" || e.RekorBundle == "" {
		return fail("a payload, a signature, a certificate and a Rekor bundle are required: not this carrier")
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil {
		return fail("signature: %w", err)
	}
	if len(sig) == 0 {
		return fail("signature is empty")
	}
	leaf, err = parseOnePEMCert(e.Certificate)
	if err != nil {
		return fail("certificate: %w", err)
	}
	// Verify signature over carried payload bytes BEFORE checking digest binding
	// (REQ-image-digest-binding), matching hashedrekord/0.0.1's sha256 body hash.
	if err := verifyPublicKeySignature(leaf.PublicKey, e.Payload, sig, hashedRekordSigHash(leaf.PublicKey), false); err != nil {
		return fail("signature over the payload: %w", err)
	}
	if err := verifySimpleSigningPayloadDigest(e.Payload, alg, sum); err != nil {
		return fail("%w", err)
	}

	var rb cosignRekorBundleJSON
	if err := json.Unmarshal([]byte(e.RekorBundle), &rb); err != nil {
		return fail("Rekor bundle: %w", err)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, time.Time{}, 0, err
		}
	}
	body, err := hashedRekordBodyUnchecked(e.Payload, sig, leaf)
	if err != nil {
		return fail("entry body: %w", err)
	}
	logID, err := hex.DecodeString(rb.Payload.LogID)
	if err != nil {
		return fail("Rekor bundle log identifier: %w", err)
	}
	if len(logID) == 0 {
		return fail("Rekor bundle log identifier is empty")
	}
	_, signedTime, err = verifyRekorSET(body, rb.Payload.IntegratedTime, rb.Payload.LogIndex, hex.EncodeToString(logID), rb.SignedEntryTimestamp, tr)
	if err != nil {
		return fail("signed entry timestamp: %w", err)
	}

	chain, err := parsePEMCerts(e.Chain)
	if err != nil {
		return fail("chain: %w", err)
	}
	if err := judgeLeafAt(leaf, chain, signedTime, tr); err != nil {
		return fail("%w", err)
	}
	if e.RFC3161Timestamp != "" {
		var ts cosignRFC3161AnnotationJSON
		if err := json.Unmarshal([]byte(e.RFC3161Timestamp), &ts); err != nil {
			return fail("RFC 3161 timestamp: %w", err)
		}
		tsaTimes, err := verifyTimestamps(ctx, [][]byte{ts.SignedRFC3161Timestamp}, sig, tr)
		if err != nil {
			return fail("%w", err)
		}
		for _, tsaTime := range tsaTimes {
			if !tsaTime.Equal(signedTime) {
				if err := judgeLeafAt(leaf, chain, tsaTime, tr); err != nil {
					return fail("%w", err)
				}
			}
		}
	}
	return leaf, signedTime, rb.Payload.LogIndex, nil
}

// judgeLeafAt judges a Fulcio leaf at a signed time (REQ-verify-signed-time,
// REQ-image-time-source): its chain verifies at that time within the Fulcio
// authority's validity window, and its signed certificate timestamp verifies
// against the root's certificate-transparency log keys.
func judgeLeafAt(leaf *x509.Certificate, extra []*x509.Certificate, at time.Time, tr *TrustedRoot) error {
	chains, err := tr.verifyFulcioAt(leaf, extra, at)
	if err != nil {
		return fmt.Errorf("provenance: certificate chain at the signed time %s: %w", at.UTC().Format(time.RFC3339), err)
	}
	if err := verifyEmbeddedSCTs(chains, 1, tr); err != nil {
		return fmt.Errorf("provenance: signed certificate timestamp: %w", err)
	}
	return nil
}

func parseOnePEMCert(pemStr string) (*x509.Certificate, error) {
	certs, err := parsePEMCerts(pemStr)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("%d certificates in PEM, want one", len(certs))
	}
	return certs[0], nil
}

func parsePEMCerts(pemStr string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(pemStr)
	for len(bytes.TrimSpace(rest)) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil, errors.New("not PEM")
		}
		if blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 {
			return nil, fmt.Errorf("unexpected PEM block %q", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, nil
}
