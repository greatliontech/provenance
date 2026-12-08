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
	cid, err := id.compile()
	if err != nil {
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
	subject, issuer, err := cid.match(leaf)
	if err != nil {
		return nil, err
	}
	vi.Subject, vi.Issuer = subject, issuer
	return vi, nil
}

func verifySigstorePayload(ctx context.Context, payload, armoredSig []byte, tr *TrustedRoot, requireTransparency bool) (*x509.Certificate, *VerifiedIdentity, error) {
	der, err := sigstoreSignature(armoredSig)
	if err != nil {
		return nil, nil, err
	}
	if len(tr.certificateAuthorities) == 0 {
		return nil, nil, errors.New("provenance: trusted root has no Fulcio certificate authorities")
	}
	leaf, _, embeddedCerts, signedBytes, si, err := verifyCMSDetailed(der, payload, true, oidData(), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("provenance: certificate chain: %w", err)
	}
	vi := &VerifiedIdentity{
		CertFingerprint:   certFingerprint(leaf),
		TrustedRootDigest: tr.digest,
	}
	if requireTransparency {
		tlog, err := offlineRekorVerifyFromSignerInfo(ctx, signedBytes, si, leaf, tr)
		if err != nil {
			return nil, nil, fmt.Errorf("provenance: rekor inclusion (offline): %w", err)
		}
		if err := setRekor(vi, tlog); err != nil {
			return nil, nil, err
		}
		if err := judgeLeafAt(leaf, embeddedCerts, time.Unix(vi.RekorIntegratedTime, 0), tr); err != nil {
			return nil, nil, err
		}
		return leaf, vi, nil
	}
	if err := tr.verifyFulcioChain(leaf, embeddedCerts); err != nil {
		return nil, nil, err
	}
	return leaf, vi, nil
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

func offlineRekorVerifyFromSignerInfo(ctx context.Context, signedBytes []byte, si cmsSignerInfo, leaf *x509.Certificate, tr *TrustedRoot) (*rekorLogEntry, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	e, err := entryFromAttrs(si.UnsignedAttrs)
	if err != nil {
		return nil, err
	}
	body, err := hashedRekordBodyUnchecked(signedBytes, si.Signature, leaf)
	if err != nil {
		return nil, err
	}
	e.CanonicalizedBody = body
	if err := verifyEmbeddedTLogEntryOffline(e, tr); err != nil {
		return nil, err
	}
	return e, nil
}
