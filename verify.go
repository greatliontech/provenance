package provenance

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// VerifiedIdentity is the proven outcome of a successful verification
// — everything a consumer needs to record what was verified and
// against what.
type VerifiedIdentity struct {
	Subject             string // the cert SAN that matched policy
	Issuer              string // the cert OIDC issuer
	CertFingerprint     string // "sha256:<hex>" of the leaf cert DER
	RekorLogIndex       int64  // transparency not required ⇒ 0; with it, a genuine entry MAY still be index 0 (Rekor logIndex minimum is 0) — not an unset sentinel
	RekorIntegratedTime int64  // 0 iff transparency was not required (a real entry's integratedTime is wall-clock seconds, never the 1970 epoch — this IS a reliable unset signal); for an image, the signed time the leaf was judged at
	TrustedRootDigest   string // the pinned-root digest verified against (TrustedRoot.Digest)
	Digest              string // for an image, the "<algorithm>:<hex>" digest verified; empty for a git object
}

// Verify verifies a git object's provenance against the policy and the
// pinned trusted root, fully offline (REQ-verify-offline): the CMS
// signature at the object form's location verifies as a detached
// signature over the split payload against a Fulcio chain ending in the
// pinned root (REQ-verify-cert-chain); with requireTransparency, the
// Rekor inclusion proof and signed entry timestamp embedded in the
// signature's unsigned attributes are bound to this signature and
// verified against the pinned root's log keys
// (REQ-verify-embedded-rekor) and the leaf is judged at the entry's
// integrated time, its chain and its signed certificate timestamp
// (REQ-verify-signed-time); and the certificate identity must match
// policy on both axes (REQ-verify-identity-match). Every failure
// returns an error and no VerifiedIdentity (REQ-verify-fail-closed).
func Verify(ctx context.Context, obj Object, id Identity, tr *TrustedRoot, requireTransparency bool) (*VerifiedIdentity, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if err := obj.validate(); err != nil {
		return nil, err
	}
	if err := id.Validate(); err != nil {
		return nil, err
	}
	if !tr.valid() {
		return nil, errors.New("provenance: nil or uninitialized trusted root")
	}
	payload, sig, err := splitSignature(obj)
	if err != nil {
		return nil, err
	}
	leaf, vi, err := verifySigstorePayload(ctx, payload, sig, tr, requireTransparency)
	if err != nil {
		return nil, err
	}
	subject, issuer, err := id.match(leaf)
	if err != nil {
		return nil, err
	}
	vi.Subject, vi.Issuer = subject, issuer
	return vi, nil
}

func verifySigstorePayload(ctx context.Context, payload, armoredSig []byte, tr *TrustedRoot, requireTransparency bool) (*x509.Certificate, *VerifiedIdentity, error) {
	leaf, der, embeddedCerts, err := verifyCertChainBytes(payload, armoredSig, tr)
	if err != nil {
		return nil, nil, err
	}
	vi := &VerifiedIdentity{
		CertFingerprint:   certFingerprint(leaf),
		TrustedRootDigest: tr.digest,
	}
	if requireTransparency {
		tlog, err := offlineRekorVerify(ctx, der, leaf, tr)
		if err != nil {
			return nil, nil, fmt.Errorf("provenance: rekor inclusion (offline): %w", err)
		}
		if err := setRekor(vi, tlog); err != nil {
			return nil, nil, err
		}
		if err := judgeLeafAt(leaf, embeddedCerts, time.Unix(vi.RekorIntegratedTime, 0), tr); err != nil {
			return nil, nil, err
		}
	}
	return leaf, vi, nil
}

func verifyCertChain(ctx context.Context, obj Object, tr *TrustedRoot) (leaf *x509.Certificate, sig []byte, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
	}
	payload, armored, err := splitSignature(obj)
	if err != nil {
		return nil, nil, err
	}
	leaf, der, _, err := verifyCertChainBytes(payload, armored, tr)
	if err != nil {
		return nil, nil, err
	}
	return leaf, der, nil
}

func verifyCertChainBytes(payload, armoredSig []byte, tr *TrustedRoot) (leaf *x509.Certificate, der []byte, embeddedCerts []*x509.Certificate, err error) {
	der, err = sigstoreSignature(armoredSig)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(tr.certificateAuthorities) == 0 {
		return nil, nil, nil, errors.New("provenance: trusted root has no Fulcio certificate authorities")
	}
	signer, _, certs, err := verifyCMS(der, payload, true, oidData, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("provenance: certificate chain: %w", err)
	}
	if err := tr.verifyFulcioChain(signer, certs); err != nil {
		return nil, nil, nil, err
	}
	return signer, der, certs, nil
}

func setRekor(vi *VerifiedIdentity, tlog *rekorLogEntry) error {
	if tlog == nil || tlog.LogIndex < 0 || tlog.IntegratedTime <= 0 {
		return errors.New("provenance: rekor entry missing logIndex/integratedTime")
	}
	vi.RekorLogIndex = tlog.LogIndex
	vi.RekorIntegratedTime = tlog.IntegratedTime
	return nil
}

func certFingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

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
	e, err := entryFromAttrs(attrs)
	if err != nil {
		return nil, err
	}
	if err := bindHashedRekordBody(ctx, e, message, siSig, leaf); err != nil {
		return nil, err
	}
	if err := verifyEmbeddedTLogEntryOffline(e, tr); err != nil {
		return nil, err
	}
	return e, nil
}
