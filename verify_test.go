package provenance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/greatliontech/stipulator/stipulate/structural"
	"pgregory.net/rapid"
)

const (
	testSubject = "nikolas.sepos@gmail.com"
	testIssuer  = "https://accounts.google.com"
)

// detachedCMS produces a PEM-armored detached CMS/PKCS7 signature over
// payload, the shape gitsign writes into a git signature location.
func detachedCMS(t *testing.T, payload []byte, chain []*x509.Certificate, signer crypto.Signer) []byte {
	t.Helper()
	der := signDetachedCMSDER(t, payload, chain, signer, nil)
	return pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})
}

func TestVerify(t *testing.T) {
	ctx := context.Background()

	vs := newVirtualCA(t)
	leaf, key := vs.generateLeafCert(t, testSubject, testIssuer)
	tr, err := ParseTrustedRoot(vs.trustedRootBytes(t))
	if err != nil {
		t.Fatalf("ParseTrustedRoot: %v", err)
	}
	policy := Identity{Issuer: testIssuer, Subject: testSubject}

	sum := sha256.Sum256(leaf.Raw)
	wantFP := "sha256:" + hex.EncodeToString(sum[:])

	signedCommit := func(t *testing.T, payload []byte, format ObjectFormat) Object {
		t.Helper()
		sig := detachedCMS(t, payload, []*x509.Certificate{leaf}, key)
		var raw []byte
		if format == SHA256 {
			raw = joinCommitRaw(payload, nil, sig)
		} else {
			raw = joinCommitRaw(payload, sig, nil)
		}
		return Object{Kind: Commit, Format: format, Raw: raw}
	}

	t.Run("happy: certificate-only commit, sha1 form", func(t *testing.T) {
		vi, err := Verify(ctx, signedCommit(t, minimalCommitPayload(), SHA1), policy, tr, false)
		if err != nil {
			t.Fatalf("Verify = %v, want nil", err)
		}
		if vi.Subject != testSubject || vi.Issuer != testIssuer {
			t.Fatalf("identity = (%q,%q), want (%q,%q)", vi.Subject, vi.Issuer, testSubject, testIssuer)
		}
		if vi.CertFingerprint != wantFP {
			t.Fatalf("CertFingerprint = %q, want %q", vi.CertFingerprint, wantFP)
		}
		if vi.TrustedRootDigest != tr.Digest() {
			t.Fatalf("TrustedRootDigest = %q, want %q", vi.TrustedRootDigest, tr.Digest())
		}
		if vi.RekorLogIndex != 0 || vi.RekorIntegratedTime != 0 {
			t.Fatalf("rekor fields = (%d,%d), want (0,0) without transparency",
				vi.RekorLogIndex, vi.RekorIntegratedTime)
		}
	})

	t.Run("happy: certificate-only commit, sha256 form", func(t *testing.T) {
		vi, err := Verify(ctx, signedCommit(t, minimalCommitPayload(), SHA256), policy, tr, false)
		if err != nil {
			t.Fatalf("Verify(sha256 form) = %v, want nil", err)
		}
		if vi.Subject != testSubject {
			t.Fatalf("subject = %q, want %q", vi.Subject, testSubject)
		}
	})

	t.Run("happy: annotated tag (in-body), either form", func(t *testing.T) {
		payload := minimalTagPayload()
		sig := detachedCMS(t, payload, []*x509.Certificate{leaf}, key)
		raw := joinTagRaw(payload, nil, nil, sig)
		for _, format := range []ObjectFormat{SHA1, SHA256} {
			vi, err := Verify(ctx, Object{Kind: Tag, Format: format, Raw: raw}, policy, tr, false)
			if err != nil {
				t.Fatalf("Verify(tag, %s) = %v, want nil", format, err)
			}
			if vi.Subject != testSubject || vi.Issuer != testIssuer {
				t.Fatalf("tag identity = (%q,%q), want (%q,%q)", vi.Subject, vi.Issuer, testSubject, testIssuer)
			}
		}
	})

	t.Run("tag message containing PEM armor still verifies: genuine trailer is last", func(t *testing.T) {
		decoy := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: []byte("decoy, not a signature")})
		payload := append([]byte{}, minimalTagPayload()...)
		payload = append(payload, decoy...)
		payload = append(payload, []byte("trailing release notes\n")...)
		sig := detachedCMS(t, payload, []*x509.Certificate{leaf}, key)
		raw := joinTagRaw(payload, nil, nil, sig)
		vi, err := Verify(ctx, Object{Kind: Tag, Format: SHA1, Raw: raw}, policy, tr, false)
		if err != nil {
			t.Fatalf("Verify(tag with PEM decoy in message) = %v, want nil", err)
		}
		if vi.Subject != testSubject {
			t.Fatalf("subject = %q, want %q", vi.Subject, testSubject)
		}
	})

	t.Run("invalid object is rejected before any crypto", func(t *testing.T) {
		if _, err := Verify(ctx, Object{Kind: "blob", Format: SHA1, Raw: []byte("x")}, policy, tr, false); err == nil ||
			!strings.Contains(err.Error(), "unknown object kind") {
			t.Fatalf("Verify = %v, want object-validation error", err)
		}
	})

	t.Run("invalid policy is rejected before any crypto", func(t *testing.T) {
		obj := signedCommit(t, minimalCommitPayload(), SHA1)
		if _, err := Verify(ctx, obj, Identity{}, tr, false); err == nil ||
			!strings.Contains(err.Error(), "is required") {
			t.Fatalf("Verify = %v, want policy-validation error", err)
		}
	})

	t.Run("nil or zero-value trusted root fails closed, never panics", func(t *testing.T) {
		obj := signedCommit(t, minimalCommitPayload(), SHA1)
		for name, badRoot := range map[string]*TrustedRoot{"nil": nil, "zero-value": {}} {
			if _, err := Verify(ctx, obj, policy, badRoot, false); err == nil ||
				!strings.Contains(err.Error(), "uninitialized trusted root") {
				t.Fatalf("Verify(%s root) = %v, want uninitialized-trusted-root error", name, err)
			}
		}
	})

	t.Run("fail-closed: unsigned commit", func(t *testing.T) {
		obj := Object{Kind: Commit, Format: SHA1, Raw: minimalCommitPayload()}
		if _, err := Verify(ctx, obj, policy, tr, false); err == nil ||
			!strings.Contains(err.Error(), "commit is not signed") {
			t.Fatalf("Verify = %v, want unsigned-commit error", err)
		}
	})

	t.Run("fail-closed: identity mismatch", func(t *testing.T) {
		obj := signedCommit(t, minimalCommitPayload(), SHA1)
		wrong := Identity{Issuer: testIssuer, Subject: "attacker@evil.example"}
		if _, err := Verify(ctx, obj, wrong, tr, false); err == nil ||
			!strings.Contains(err.Error(), "SAN") {
			t.Fatalf("Verify = %v, want identity-mismatch error", err)
		}
	})

	t.Run("fail-closed: tampered payload", func(t *testing.T) {
		good := minimalCommitPayload()
		sig := detachedCMS(t, good, []*x509.Certificate{leaf}, key)
		tampered := bytes.Replace(good, []byte("fixture commit"), []byte("ATTACKER commit"), 1)
		raw := joinCommitRaw(tampered, sig, nil)
		if _, err := Verify(ctx, Object{Kind: Commit, Format: SHA1, Raw: raw}, policy, tr, false); err == nil ||
			!strings.Contains(err.Error(), "certificate chain") {
			t.Fatalf("Verify = %v, want detached-verify failure on tampered payload", err)
		}
	})

	t.Run("fail-closed: untrusted signer (different CA)", func(t *testing.T) {
		other := newVirtualCA(t)
		oLeaf, oKey := other.generateLeafCert(t, testSubject, testIssuer)
		payload := minimalCommitPayload()
		sig := detachedCMS(t, payload, []*x509.Certificate{oLeaf}, oKey)
		raw := joinCommitRaw(payload, sig, nil)
		if _, err := Verify(ctx, Object{Kind: Commit, Format: SHA1, Raw: raw}, policy, tr, false); err == nil ||
			!strings.Contains(err.Error(), "certificate chain") {
			t.Fatalf("Verify = %v, want untrusted-chain failure", err)
		}
	})

	t.Run("fail-closed: trusted root without Fulcio CAs", func(t *testing.T) {
		empty, err := ParseTrustedRoot([]byte(`{"mediaType":"` + trustedRootMediaType01 + `"}`))
		if err != nil {
			t.Fatalf("ParseTrustedRoot(empty): %v", err)
		}
		obj := signedCommit(t, minimalCommitPayload(), SHA1)
		if _, err := Verify(ctx, obj, policy, empty, false); err == nil ||
			!strings.Contains(err.Error(), "no Fulcio certificate authorities") {
			t.Fatalf("Verify(no-CA root) = %v, want no-Fulcio-CA error", err)
		}
	})

	t.Run("fail-closed: transparency required but no embedded proof", func(t *testing.T) {
		obj := signedCommit(t, minimalCommitPayload(), SHA1)
		if _, err := Verify(ctx, obj, policy, tr, true); err == nil ||
			!strings.Contains(err.Error(), "rekor inclusion (offline)") {
			t.Fatalf("Verify = %v, want fail-closed transparency error", err)
		}
	})
}

// TestVerify_EmbeddedFixture is the real-bytes end-to-end proof of the
// embedded offline-verifiable path: a genuine gitsign rekorMode=offline
// commit, transparency required, verified fully offline against the
// contemporaneous pinned trusted root. Asserts the exact identity
// recorded in testdata/NOTICE.md.
func TestVerify_EmbeddedFixture(t *testing.T) {
	raw, tr := loadEmbeddedFixture(t)
	vi, err := Verify(context.Background(), Object{Kind: Commit, Format: SHA1, Raw: raw},
		Identity{Issuer: fixtureIssuer, Subject: fixtureSubject}, tr, true)
	if err != nil {
		t.Fatalf("Verify(embedded fixture, transparency) = %v, want nil", err)
	}
	if vi.Subject != fixtureSubject || vi.Issuer != fixtureIssuer {
		t.Fatalf("identity = (%q,%q), want (%q,%q)", vi.Subject, vi.Issuer, fixtureSubject, fixtureIssuer)
	}
	if vi.CertFingerprint != fixtureCertFP {
		t.Fatalf("CertFingerprint = %q, want %q", vi.CertFingerprint, fixtureCertFP)
	}
	if vi.RekorLogIndex != fixtureLogIdx || vi.RekorIntegratedTime != fixtureIntTime {
		t.Fatalf("rekor = (%d,%d), want (%d,%d)", vi.RekorLogIndex, vi.RekorIntegratedTime, fixtureLogIdx, fixtureIntTime)
	}
	if vi.TrustedRootDigest != fixtureRootDig {
		t.Fatalf("TrustedRootDigest = %q, want %q", vi.TrustedRootDigest, fixtureRootDig)
	}
}

// TestSetRekor pins the guard against a transparency entry missing its
// log coordinates: the fields are copied only when both are valid,
// and a partial or nil entry is an error, never a zero-valued identity field.
func TestSetRekor(t *testing.T) {
	idx, ts := int64(5), int64(1700000001)
	t.Run("nil entry fails", func(t *testing.T) {
		vi := &VerifiedIdentity{}
		if err := setRekor(vi, nil); err == nil ||
			!strings.Contains(err.Error(), "missing logIndex/integratedTime") {
			t.Fatalf("setRekor(nil) = %v, want missing-fields error", err)
		}
	})
	t.Run("negative logIndex fails", func(t *testing.T) {
		vi := &VerifiedIdentity{}
		if err := setRekor(vi, &rekorLogEntry{LogIndex: -1, IntegratedTime: ts}); err == nil ||
			!strings.Contains(err.Error(), "missing logIndex/integratedTime") {
			t.Fatalf("setRekor = %v, want missing-fields error", err)
		}
	})
	t.Run("non-positive integratedTime fails", func(t *testing.T) {
		vi := &VerifiedIdentity{}
		if err := setRekor(vi, &rekorLogEntry{LogIndex: idx, IntegratedTime: 0}); err == nil ||
			!strings.Contains(err.Error(), "missing logIndex/integratedTime") {
			t.Fatalf("setRekor = %v, want missing-fields error", err)
		}
	})
	t.Run("copies both coordinates including zero logIndex", func(t *testing.T) {
		vi := &VerifiedIdentity{}
		if err := setRekor(vi, &rekorLogEntry{LogIndex: 0, IntegratedTime: ts}); err != nil {
			t.Fatalf("setRekor = %v, want nil", err)
		}
		if vi.RekorLogIndex != 0 || vi.RekorIntegratedTime != ts {
			t.Fatalf("rekor = (%d,%d), want (0,%d)", vi.RekorLogIndex, vi.RekorIntegratedTime, ts)
		}
	})
}

// TestParseCMS pins the single CMS-structural-parse path: the DER the
// kind selection yielded parses, a PEM block handed to it does not —
// the block type is judged before the bytes are read, and the parse
// takes the bytes alone — and each malformed layer fails with its own
// error so no failure is silently absorbed by a later stage.
func TestParseCMS(t *testing.T) {
	der, _ := fixtureSigLeaf(t)

	t.Run("the signature's DER parses", func(t *testing.T) {
		if _, err := parseCMS(der); err != nil {
			t.Fatalf("parseCMS(DER) = %v, want nil", err)
		}
	})
	t.Run("a PEM block is not the parse's input", func(t *testing.T) {
		armored := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})
		if _, err := parseCMS(armored); err == nil ||
			!strings.Contains(err.Error(), "parse CMS") {
			t.Fatalf("parseCMS(PEM) = %v, want parse-CMS error", err)
		}
	})
	t.Run("garbage fails at ContentInfo", func(t *testing.T) {
		if _, err := parseCMS([]byte("not a signature")); err == nil ||
			!strings.Contains(err.Error(), "parse CMS") {
			t.Fatalf("parseCMS(garbage) = %v, want parse-CMS error", err)
		}
	})
	t.Run("non-signed-data content type fails at signed-data", func(t *testing.T) {
		inner, err := asn1.Marshal([]byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		der, err := asn1.Marshal(cmsContentInfo{
			ContentType: oidData(),
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseCMS(der); err == nil ||
			!strings.Contains(err.Error(), "CMS signed-data") {
			t.Fatalf("parseCMS(id-data) = %v, want signed-data error", err)
		}
	})
	t.Run("signed-data without signers fails", func(t *testing.T) {
		sha256Alg := pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256(), Parameters: asn1.NullRawValue}
		der := encodeSignedDataDER(t, &cmsSignedData{
			Version: 1,
			DigestAlgorithms: asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSet,
				IsCompound: true,
				Bytes:      mustMarshalASN1(t, sha256Alg),
			},
			EncapContentInfo: cmsEncapsulatedContentInfo{EContentType: oidData()},
		})
		if _, err := parseCMS(der); err == nil ||
			!strings.Contains(err.Error(), "no signers") {
			t.Fatalf("parseCMS(no signers) = %v, want no-signers error", err)
		}
	})
	t.Run("empty certificates field fails closed in verifyCMS", func(t *testing.T) {
		vs := newVirtualCA(t)
		leaf, key := vs.generateLeafCert(t, testSubject, testIssuer)
		payload := []byte("payload")
		validDER := signDetachedCMSDER(t, payload, []*x509.Certificate{leaf}, key, nil)
		sd, err := parseSignedData(validDER)
		if err != nil {
			t.Fatal(err)
		}
		sd.Certificates = asn1.RawValue{}
		strippedDER := encodeSignedDataDER(t, sd)
		if _, _, _, err := verifyCMS(strippedDER, payload, true, oidData(), nil); err == nil ||
			!strings.Contains(err.Error(), "no certificates in CMS signature") {
			t.Fatalf("verifyCMS(empty certificates) = %v, want no-certificates error", err)
		}
	})
}

// parseSignerInfo and offlineRekorVerify are test helpers exercising
// embedded transparency verification against raw CMS DER bytes.
func parseSignerInfo(der []byte, leaf *x509.Certificate) (message, siSig []byte, attrs []cmsAttribute, err error) {
	si, err := parseCMS(der)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := si.findCertificate([]*x509.Certificate{leaf}); err != nil {
		return nil, nil, nil, fmt.Errorf("provenance: signer certificate mismatch: %w", err)
	}
	message, _, err = si.marshaledSignedAttrs()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("provenance: marshal signed attrs: %w", err)
	}
	return message, si.Signature, si.UnsignedAttrs, nil
}

func offlineRekorVerify(ctx context.Context, der []byte, leaf *x509.Certificate, tr *TrustedRoot) (*rekorLogEntry, error) {
	message, siSig, attrs, err := parseSignerInfo(der, leaf)
	if err != nil {
		return nil, err
	}
	if _, err := HashedRekordBody(ctx, message, siSig, leaf); err != nil {
		return nil, err
	}
	return offlineRekorVerifyFromSignerInfo(ctx, message, cmsSignerInfo{Signature: siSig, UnsignedAttrs: attrs}, leaf, tr)
}

// TestParseSignerInfo pins the signer-extraction stage: parse failures
// pass through unchanged and a leaf that is not the CMS signer is a
// mismatch, never silently accepted.
func TestParseSignerInfo(t *testing.T) {
	sig, leaf := fixtureSigLeaf(t)

	t.Run("happy: fixture signer yields message, signature, attrs", func(t *testing.T) {
		message, siSig, attrs, err := parseSignerInfo(sig, leaf)
		if err != nil {
			t.Fatalf("parseSignerInfo = %v, want nil", err)
		}
		if len(message) == 0 || len(siSig) == 0 || len(attrs) == 0 {
			t.Fatalf("empty extraction: message=%d sig=%d attrs=%d", len(message), len(siSig), len(attrs))
		}
	})
	t.Run("garbage passes the parse error through", func(t *testing.T) {
		if _, _, _, err := parseSignerInfo([]byte("junk"), leaf); err == nil ||
			!strings.Contains(err.Error(), "parse CMS") {
			t.Fatalf("parseSignerInfo(junk) = %v, want parse-CMS error", err)
		}
	})
	t.Run("wrong leaf is a signer mismatch", func(t *testing.T) {
		other := selfSignedNoIssuer(t, "other@example.com")
		if _, _, _, err := parseSignerInfo(sig, other); err == nil ||
			!strings.Contains(err.Error(), "signer certificate mismatch") {
			t.Fatalf("parseSignerInfo(wrong leaf) = %v, want mismatch error", err)
		}
	})
}

// TestOfflineRekorVerify pins the embedded transparency stage in
// isolation: the fixture proof verifies against its pinned root, fails
// against a different root's log keys, and a wrong leaf never reaches
// log verification.
func TestOfflineRekorVerify(t *testing.T) {
	ctx := context.Background()
	sig, leaf := fixtureSigLeaf(t)
	_, fixtureTr := loadEmbeddedFixture(t)

	t.Run("happy: proof verifies against the pinned root", func(t *testing.T) {
		e, err := offlineRekorVerify(ctx, sig, leaf, fixtureTr)
		if err != nil {
			t.Fatalf("offlineRekorVerify = %v, want nil", err)
		}
		if e.LogIndex != fixtureLogIdx {
			t.Fatalf("logIndex = %d, want %d", e.LogIndex, fixtureLogIdx)
		}
	})
	t.Run("fail-closed: a different trusted root's log keys reject the proof", func(t *testing.T) {
		vs := newVirtualCA(t)
		wrongTr, err := ParseTrustedRoot(vs.trustedRootBytes(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := offlineRekorVerify(ctx, sig, leaf, wrongTr); err == nil {
			t.Fatal("offlineRekorVerify(wrong root) = nil, want error")
		}
	})
	t.Run("fail-closed: wrong leaf is rejected before log verification", func(t *testing.T) {
		other := selfSignedNoIssuer(t, "other@example.com")
		if _, err := offlineRekorVerify(ctx, sig, other, fixtureTr); err == nil ||
			!strings.Contains(err.Error(), "signer certificate mismatch") {
			t.Fatalf("offlineRekorVerify(wrong leaf) = %v, want mismatch error", err)
		}
	})

	t.Run("fail-closed: a genuine embedded entry does not cover a tampered signature", func(t *testing.T) {
		sd, err := parseSignedData(sig)
		if err != nil {
			t.Fatal(err)
		}
		sd.SignerInfos[0].Signature[0] ^= 0x01
		tampered := encodeSignedDataDER(t, sd)
		if _, err := offlineRekorVerify(ctx, tampered, leaf, fixtureTr); err == nil ||
			!strings.Contains(err.Error(), "canonicalizing entry") {
			t.Fatalf("offlineRekorVerify(tampered sig, genuine entry) = %v, want binding failure", err)
		}
	})

	t.Run("fail-closed: transparency cannot be transplanted onto a different signature", func(t *testing.T) {
		vs := newVirtualCA(t)
		vLeaf, vKey := vs.generateLeafCert(t, testSubject, testIssuer)
		fixSD, err := parseSignedData(sig)
		if err != nil {
			t.Fatal(err)
		}
		var tlogAttr *cmsAttribute
		for i, a := range fixSD.SignerInfos[0].UnsignedAttrs {
			if a.Type.Equal(oidRekorTransparencyLogEntry()) {
				tlogAttr = &fixSD.SignerInfos[0].UnsignedAttrs[i]
				break
			}
		}
		if tlogAttr == nil {
			t.Fatal("fixture carries no embedded tlog attribute")
		}
		transplanted := signDetachedCMSDER(t, minimalCommitPayload(), []*x509.Certificate{vLeaf}, vKey, []cmsAttribute{*tlogAttr})

		_, err = offlineRekorVerify(ctx, transplanted, vLeaf, fixtureTr)
		if err == nil {
			t.Fatal("offlineRekorVerify(transplanted entry) = nil, want inclusion failure")
		}
		if strings.Contains(err.Error(), "canonicalizing entry") {
			t.Fatalf("failed at canonicalization (%v); the transplant must survive to the inclusion stage to witness the body binding", err)
		}
	})
}

// TestVerifyFailsClosedUnderCorruption proves REQ-verify-fail-closed as
// a for-all property over corruptions of genuinely verifiable objects —
// the real transparency-carrying SHA-1 commit fixture, a certificate-
// only SHA-256-form commit, and an in-body-signed tag: for any
// single-byte flip, truncation, or insertion anywhere in the raw bytes,
// Verify either fails with an error and no identity, or — when the
// corruption is semantically neutral (e.g. inside tolerated PEM slack)
// — succeeds with the exact identity of the uncorrupted object.
func TestVerifyFailsClosedUnderCorruption(t *testing.T) {
	ctx := context.Background()
	fixtureRaw, fixtureTr := loadEmbeddedFixture(t)

	vs := newVirtualCA(t)
	leaf, key := vs.generateLeafCert(t, testSubject, testIssuer)
	vsTr, err := ParseTrustedRoot(vs.trustedRootBytes(t))
	if err != nil {
		t.Fatalf("ParseTrustedRoot: %v", err)
	}
	commitPayload := minimalCommitPayload()
	commitSig := detachedCMS(t, commitPayload, []*x509.Certificate{leaf}, key)
	sha256Commit := joinCommitRaw(commitPayload, nil, commitSig)
	tagPayload := minimalTagPayload()
	tagSig := detachedCMS(t, tagPayload, []*x509.Certificate{leaf}, key)
	signedTag := joinTagRaw(tagPayload, nil, nil, tagSig)

	shapes := []struct {
		name     string
		obj      Object
		tr       *TrustedRoot
		requireT bool
	}{
		{"embedded sha1 commit", Object{Commit, SHA1, fixtureRaw}, fixtureTr, true},
		{"certificate-only sha256-form commit", Object{Commit, SHA256, sha256Commit}, vsTr, false},
		{"in-body signed tag", Object{Tag, SHA1, signedTag}, vsTr, false},
	}
	policy := Identity{Issuer: fixtureIssuer, Subject: fixtureSubject}
	genuine := make([]VerifiedIdentity, len(shapes))
	for i, s := range shapes {
		vi, err := Verify(ctx, s.obj, policy, s.tr, s.requireT)
		if err != nil {
			t.Fatalf("uncorrupted %s does not verify: %v", s.name, err)
		}
		genuine[i] = *vi
	}

	rapid.Check(t, func(rt *rapid.T) {
		si := rapid.IntRange(0, len(shapes)-1).Draw(rt, "shape")
		s, raw := shapes[si], shapes[si].obj.Raw
		pos := rapid.IntRange(0, len(raw)-1).Draw(rt, "pos")
		corrupted := make([]byte, 0, len(raw)+1)
		switch rapid.IntRange(0, 2).Draw(rt, "op") {
		case 0:
			corrupted = append(corrupted, raw...)
			b := rapid.Byte().Draw(rt, "byte")
			if b == corrupted[pos] {
				b ^= 0xff
			}
			corrupted[pos] = b
		case 1:
			if pos == 0 {
				pos = 1
			}
			corrupted = append(corrupted, raw[:pos]...)
		default:
			corrupted = append(corrupted, raw[:pos]...)
			corrupted = append(corrupted, rapid.Byte().Draw(rt, "ins"))
			corrupted = append(corrupted, raw[pos:]...)
		}
		vi, err := Verify(ctx, Object{Kind: s.obj.Kind, Format: s.obj.Format, Raw: corrupted}, policy, s.tr, s.requireT)
		if (vi == nil) == (err == nil) {
			t.Fatalf("%s: partial success: vi=%v err=%v", s.name, vi, err)
		}
		if err == nil && *vi != genuine[si] {
			t.Fatalf("%s: corruption minted a different identity:\ngot  %+v\nwant %+v", s.name, *vi, genuine[si])
		}
	})
}

// TestVerifyEmbeddedFixtureUsesNoNetwork witnesses REQ-verify-offline
// over the full real-bytes path: with the process-default HTTP
// transport replaced by one that fails every request, the complete
// transparency-required verification still succeeds.
func TestVerifyEmbeddedFixtureUsesNoNetwork(t *testing.T) {
	raw, tr := loadEmbeddedFixture(t)
	prev := http.DefaultTransport
	http.DefaultTransport = networkGuard{t: t}
	defer func() { http.DefaultTransport = prev }()

	vi, err := Verify(context.Background(), Object{Kind: Commit, Format: SHA1, Raw: raw},
		Identity{Issuer: fixtureIssuer, Subject: fixtureSubject}, tr, true)
	if err != nil {
		t.Fatalf("Verify with network disabled = %v, want nil", err)
	}
	if vi.Subject != fixtureSubject {
		t.Fatalf("subject = %q, want %q", vi.Subject, fixtureSubject)
	}
}

// TestProductionImportsCarryNoNetworkCapability proves the structural
// half of REQ-verify-offline: production code imports only pure
// cryptographic, encoding, glob, and signed-note packages — no net,
// no net/http, and no transitive network client stack anywhere in the
// module graph.
func TestProductionImportsCarryNoNetworkCapability(t *testing.T) {
	structural.ImportAllowlist(t, "github.com/greatliontech/provenance", map[string]structural.ImportRule{
		"github.com/greatliontech/provenance": {
			Internal: []string{
				"github.com/greatliontech/provenance/internal/jcs",
			},
			ThirdParty: []string{
				"github.com/ProtonMail/go-crypto/openpgp",
				"github.com/ProtonMail/go-crypto/openpgp/armor",
				"github.com/ProtonMail/go-crypto/openpgp/errors",
				"github.com/ProtonMail/go-crypto/openpgp/packet",
				"github.com/greatliontech/glob",
				"golang.org/x/crypto/ssh",
				"golang.org/x/mod/sumdb/note",
			},
			RestrictStandardLibrary: true,
			StandardLibrary: []string{
				"bytes", "context", "crypto", "crypto/ecdsa", "crypto/ed25519", "crypto/elliptic",
				"crypto/rsa", "crypto/sha256", "crypto/sha512", "crypto/subtle", "crypto/x509",
				"crypto/x509/pkix", "encoding/asn1", "encoding/base64", "encoding/binary",
				"encoding/hex", "encoding/json", "encoding/pem", "errors", "fmt", "hash", "io",
				"math", "math/big", "math/bits", "net/url", "os", "regexp", "slices", "strconv",
				"strings", "time", "unicode", "unicode/utf8",
			},
		},
	})
	structural.ImportAllowlist(t, "github.com/greatliontech/provenance/internal/jcs", map[string]structural.ImportRule{
		"github.com/greatliontech/provenance/internal/jcs": {
			RestrictStandardLibrary: true,
			StandardLibrary: []string{
				"bytes", "encoding/json", "errors", "fmt", "io", "math", "slices",
				"strconv", "strings", "unicode/utf16", "unicode/utf8",
			},
		},
	})
}

type networkGuard struct{ t *testing.T }

func (g networkGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	g.t.Errorf("network attempt during offline verification: %s %s", r.Method, r.URL)
	return nil, fmt.Errorf("network disabled: %s", r.URL)
}

// TestVerify_OnlineModeFixtureFailsClosed is the real-bytes proof of the
// embedded-only stance: a genuine gitsign default-online-mode commit (no
// embedded proof) is unverifiable with transparency required and MUST
// fail closed.
func TestVerify_OnlineModeFixtureFailsClosed(t *testing.T) {
	raw, err := os.ReadFile("testdata/gitsign-online-fixture-commit.txt")
	if err != nil {
		t.Fatalf("read online fixture: %v", err)
	}
	obj := Object{Kind: Commit, Format: SHA1, Raw: raw}

	has, err := HasEmbeddedRekor(obj)
	if err != nil {
		t.Fatalf("HasEmbeddedRekor = %v, want nil (commit is validly signed, just online-mode)", err)
	}
	if has {
		t.Fatal("HasEmbeddedRekor = true, want false for a default-online-mode commit")
	}

	_, tr := loadEmbeddedFixture(t)
	if _, err := Verify(context.Background(), obj,
		Identity{Issuer: fixtureIssuer, Subject: fixtureSubject}, tr, true); err == nil {
		t.Fatal("Verify(online-mode, transparency) = nil, want fail-closed error")
	}
}
