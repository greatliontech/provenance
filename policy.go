package provenance

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Policy states the signers a caller accepts for existential evaluation
// across attached git signatures or OCI image carriers
// (REQ-verify-policy-shape, REQ-verify-multi-object,
// REQ-image-multi-carrier): zero or more OIDC Identities paired with a
// pinned TrustedRoot, and zero or more PinnedKeys, with at least one
// Identity or PinnedKey configured.
type Policy struct {
	// TrustedRoot anchors Sigstore keyless verification when Identities
	// is non-empty.
	TrustedRoot *TrustedRoot
	// Identities lists the accepted OIDC identity policies, evaluated
	// in order.
	Identities []Identity
	// RequireTransparency requires an embedded Rekor transparency proof
	// and signed-time leaf judgment on Git Sigstore signatures; keyless
	// OCI image verification always requires transparency and a signed
	// time regardless of this flag.
	RequireTransparency bool
	// Keys lists the accepted pinned public keys (OpenPGP or SSH for
	// git objects; PKIX for OCI image carriers).
	Keys []PinnedKey
}

// Validate enforces Policy's structural contract before any
// cryptographic verification runs (REQ-verify-policy-shape).
func (p Policy) Validate() error {
	_, err := p.compile()
	return err
}

func (p Policy) compile() ([]compiledIdentity, error) {
	if len(p.Identities) == 0 && len(p.Keys) == 0 {
		return nil, errors.New("provenance: provenance policy names neither identities nor pinned keys")
	}
	var compiled []compiledIdentity
	if len(p.Identities) > 0 {
		compiled = make([]compiledIdentity, len(p.Identities))
		for i, id := range p.Identities {
			cid, err := id.compile()
			if err != nil {
				return nil, fmt.Errorf("provenance: provenance policy identity %d: %w", i, err)
			}
			compiled[i] = cid
		}
		if !p.TrustedRoot.valid() {
			return nil, errors.New("provenance: provenance policy with identities requires an initialized trusted root")
		}
	}
	for i, k := range p.Keys {
		if !k.valid() {
			return nil, fmt.Errorf("provenance: provenance policy pinned key %d is uninitialized", i)
		}
	}
	return compiled, nil
}

// Result is the proven outcome of VerifyObject or VerifyImageCarriers:
// on success, exactly one of Identity (for a matched Sigstore keyless
// signature) or Key (for a matched pinned-key signature) is non-nil.
type Result struct {
	Identity *VerifiedIdentity
	Key      *VerifiedKey
}

// VerifyObject evaluates policy existentially across all signatures
// attached at obj's form-specific signature location
// (REQ-verify-multi-object): multiple gpgsig/gpgsig-sha256 headers or
// concatenated armored blocks on a commit, or contiguous trailing
// armored blocks on an annotated tag. It returns on the first signature
// that cryptographically verifies over the exact signed payload and
// matches policy; unrelated, expired, malformed, or unaccepted
// co-signatures never poison a valid match.
func VerifyObject(ctx context.Context, obj Object, policy Policy) (*Result, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if err := obj.validate(); err != nil {
		return nil, err
	}
	compiled, err := policy.compile()
	if err != nil {
		return nil, err
	}
	candidates, err := splitCandidateSignatures(obj)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, cand := range candidates {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if cand.err != nil {
			errs = append(errs, cand.err)
			continue
		}
		kind, err := signatureFrame(cand.sig)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		switch kind {
		case Sigstore:
			if len(compiled) == 0 {
				errs = append(errs, fmt.Errorf("%w: policy accepts pinned keys only, got sigstore signature", ErrSignatureKind))
				continue
			}
			leaf, vi, err := verifySigstorePayload(ctx, cand.payload, cand.sig, policy.TrustedRoot, policy.RequireTransparency)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			iss, subjects, err := certIdentity(leaf)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			for _, cid := range compiled {
				subject, issuer, mErr := cid.matchExtracted(iss, subjects)
				if mErr == nil {
					vi.Subject, vi.Issuer = subject, issuer
					return &Result{Identity: vi}, nil
				}
				errs = append(errs, mErr)
			}
		case SSH, OpenPGP:
			if len(policy.Keys) == 0 {
				errs = append(errs, fmt.Errorf("%w: policy accepts keyless identities only, got %s signature", ErrSignatureKind, kind))
				continue
			}
			vk, err := verifyPinnedBytes(cand.payload, cand.sig, policy.Keys)
			if err == nil {
				return &Result{Key: vk}, nil
			}
			errs = append(errs, err)
		default:
			errs = append(errs, fmt.Errorf("%w: unsupported git signature kind %q", ErrSignatureKind, kind))
		}
	}
	return nil, fmt.Errorf("provenance: no attached signature satisfied policy: %w", errors.Join(errs...))
}

// VerifyImageCarriers evaluates policy existentially across carriers
// over digest ("<algorithm>:<hex>") (REQ-image-multi-carrier): keyless
// carriers verify against policy.Identities and policy.TrustedRoot, and
// key-signed carriers verify against policy.Keys (PKIX). It returns on
// the first carrier that cryptographically verifies over digest and
// matches policy. Unrelated, malformed, expired, wrong-digest, or
// unaccepted carriers never poison a valid match.
func VerifyImageCarriers(ctx context.Context, digest string, carriers []ImageCarrier, policy Policy) (*Result, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	alg, sum, err := parseDigest(digest)
	if err != nil {
		return nil, err
	}
	compiled, err := policy.compile()
	if err != nil {
		return nil, err
	}
	if len(carriers) == 0 {
		return nil, errors.New("provenance: no image carriers")
	}
	canonicalDigest := alg + ":" + hex.EncodeToString(sum)
	var errs []error
	for _, rawCarrier := range carriers {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		c, err := carrierValue(rawCarrier)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		switch v := c.(type) {
		case SigstoreBundle:
			sb, err := parseBundleJSON(v.JSON)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if sb.VerificationMaterial == nil {
				errs = append(errs, errors.New("provenance: bundle missing verificationMaterial"))
				continue
			}
			if sb.VerificationMaterial.PublicKey != nil && (sb.VerificationMaterial.Certificate != nil || sb.VerificationMaterial.X509CertificateChain != nil) {
				errs = append(errs, errors.New("provenance: bundle verificationMaterial sets both publicKey and certificate material"))
				continue
			}
			if sb.VerificationMaterial.PublicKey != nil {
				if len(policy.Keys) == 0 {
					errs = append(errs, fmt.Errorf("%w: policy accepts keyless identities only, got key-signed carrier", ErrSignatureKind))
					continue
				}
				vk, err := verifyImageBundlePinnedParsed(sb, alg, sum, canonicalDigest, policy.Keys)
				if err == nil {
					return &Result{Key: vk}, nil
				}
				errs = append(errs, err)
				continue
			}
			if len(compiled) == 0 {
				errs = append(errs, fmt.Errorf("%w: policy accepts pinned keys only, got keyless carrier", ErrSignatureKind))
				continue
			}
			leaf, signedTime, logIndex, err := verifyBundleParsed(ctx, sb, alg, sum, policy.TrustedRoot)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			res, mErrs := matchImageIdentity(leaf, signedTime, logIndex, canonicalDigest, compiled, policy.TrustedRoot)
			if res != nil {
				return res, nil
			}
			errs = append(errs, mErrs...)
		case SimpleSigningEnvelope:
			if len(v.Payload) > 0 && v.Signature != "" && v.Certificate == "" && v.Chain == "" {
				if len(policy.Keys) == 0 {
					errs = append(errs, fmt.Errorf("%w: policy accepts keyless identities only, got key-signed carrier", ErrSignatureKind))
					continue
				}
				vk, err := verifyImageEnvelopePinned(v, alg, sum, canonicalDigest, policy.Keys)
				if err == nil {
					return &Result{Key: vk}, nil
				}
				errs = append(errs, err)
				continue
			}
			if len(compiled) == 0 {
				errs = append(errs, fmt.Errorf("%w: policy accepts pinned keys only, got keyless carrier", ErrSignatureKind))
				continue
			}
			leaf, signedTime, logIndex, err := verifyEnvelope(ctx, v, alg, sum, policy.TrustedRoot)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			res, mErrs := matchImageIdentity(leaf, signedTime, logIndex, canonicalDigest, compiled, policy.TrustedRoot)
			if res != nil {
				return res, nil
			}
			errs = append(errs, mErrs...)
		default:
			errs = append(errs, fmt.Errorf("provenance: unsupported carrier %T", c))
		}
	}
	return nil, fmt.Errorf("provenance: no image carrier satisfied policy: %w", errors.Join(errs...))
}

func matchImageIdentity(leaf *x509.Certificate, signedTime time.Time, logIndex int64, canonicalDigest string, compiled []compiledIdentity, tr *TrustedRoot) (*Result, []error) {
	iss, subjects, err := certIdentity(leaf)
	if err != nil {
		return nil, []error{err}
	}
	var errs []error
	for _, cid := range compiled {
		subject, issuer, mErr := cid.matchExtracted(iss, subjects)
		if mErr == nil {
			return &Result{
				Identity: &VerifiedIdentity{
					Subject:             subject,
					Issuer:              issuer,
					CertFingerprint:     certFingerprint(leaf),
					RekorLogIndex:       logIndex,
					RekorIntegratedTime: signedTime.Unix(),
					TrustedRootDigest:   tr.digest,
					Digest:              canonicalDigest,
				},
			}, nil
		}
		errs = append(errs, mErr)
	}
	return nil, errs
}
