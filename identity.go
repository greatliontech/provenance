package provenance

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/greatliontech/glob"
)

func oidFulcioIssuerV1() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
}
func oidFulcioOtherName() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 7}
}
func oidFulcioIssuerV2() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
}
func oidSubjectAltName() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 5, 29, 17} }

type fulcioOtherName struct {
	ID    asn1.ObjectIdentifier
	Value string `asn1:"utf8,explicit,tag:0"`
}

// Identity is the caller's statement of who may sign
// (REQ-verify-identity-match): each axis carries exactly one pattern
// kind — an exact string, a full-match regular expression, or a
// full-input glob (`/`-separated component semantics, using the
// greatliontech/glob pattern language).
type Identity struct {
	Issuer       string // exact OIDC issuer   (xor the other Issuer kinds)
	IssuerRegex  string // OIDC issuer regex   (xor)
	IssuerGlob   string // OIDC issuer glob    (xor)
	Subject      string // exact cert SAN      (xor the other Subject kinds)
	SubjectRegex string // cert SAN regex      (xor)
	SubjectGlob  string // cert SAN glob       (xor)
}

// ErrIdentityMismatch marks a certificate whose extracted identity does
// not satisfy the policy on some axis (REQ-verify-identity-match) — a
// cryptographically valid signature by a signer the policy does not
// accept, as opposed to invalid or unverifiable evidence. Callers whose
// own policy tolerates unsigned subjects classify on it: an unaccepted
// signer is a non-acceptance, not proof of tampering.
const ErrIdentityMismatch Error = "provenance: certificate identity does not match policy"

type axisMatcher struct {
	exact string
	re    *regexp.Regexp
	glb   *glob.Pattern
}

func (m axisMatcher) match(value string) bool {
	if m.re != nil {
		return m.re.MatchString(value)
	}
	if m.glb != nil {
		return m.glb.Match(value)
	}
	return value == m.exact
}

type compiledIdentity struct {
	issuer  axisMatcher
	subject axisMatcher
}

// Validate enforces the policy shape (REQ-verify-policy-shape). A
// policy naming none or several of an axis's pattern kinds is ambiguous
// intent and is rejected up front: an unusable policy must never
// silently pass a subject.
func (id Identity) Validate() error {
	_, err := id.compile()
	return err
}

func (id Identity) compile() (compiledIdentity, error) {
	iss, err := compileAxis("Issuer", id.Issuer, id.IssuerRegex, id.IssuerGlob)
	if err != nil {
		return compiledIdentity{}, err
	}
	subj, err := compileAxis("Subject", id.Subject, id.SubjectRegex, id.SubjectGlob)
	if err != nil {
		return compiledIdentity{}, err
	}
	return compiledIdentity{issuer: iss, subject: subj}, nil
}

func compileAxis(axis, exact, pat, glb string) (axisMatcher, error) {
	n := 0
	for _, s := range []string{exact, pat, glb} {
		if s != "" {
			n++
		}
	}
	switch {
	case n == 0:
		return axisMatcher{}, fmt.Errorf("provenance: identity policy: one of %s, %[1]sRegex, or %[1]sGlob is required", axis)
	case n > 1:
		return axisMatcher{}, fmt.Errorf("provenance: identity policy: %s, %[1]sRegex, and %[1]sGlob are mutually exclusive", axis)
	}
	// Compile the BARE pattern first, then the anchored `\A(?:…)\z` form.
	// Bare compilation rejects patterns whose unbalanced parentheses would
	// break out of the wrapper group, while anchored compilation rejects
	// patterns such as an unterminated `\Q` that would swallow the closing
	// `)\z` of the wrapper and fail silently at match time.
	if pat != "" {
		if _, err := regexp.Compile(pat); err != nil {
			return axisMatcher{}, fmt.Errorf("provenance: identity policy: invalid %sRegex: %w", axis, err)
		}
		re, err := regexp.Compile(`\A(?:` + pat + `)\z`)
		if err != nil {
			return axisMatcher{}, fmt.Errorf("provenance: identity policy: invalid %sRegex: %w", axis, err)
		}
		return axisMatcher{re: re}, nil
	}
	if glb != "" {
		p, err := glob.Compile(glb)
		if err != nil {
			return axisMatcher{}, fmt.Errorf("provenance: identity policy: invalid %sGlob: %w", axis, err)
		}
		return axisMatcher{glb: p}, nil
	}
	return axisMatcher{exact: exact}, nil
}

func parseFulcioIssuer(exts []pkix.Extension) (string, error) {
	var v1, v2 string
	hasV1, hasV2 := false, false
	oidV1 := oidFulcioIssuerV1()
	oidV2 := oidFulcioIssuerV2()
	for _, e := range exts {
		switch {
		case e.Id.Equal(oidV1):
			if hasV1 {
				return "", errors.New("duplicate Fulcio v1 issuer extension")
			}
			hasV1 = true
			v1 = string(e.Value)
		case e.Id.Equal(oidV2):
			if hasV2 {
				return "", errors.New("duplicate Fulcio v2 issuer extension")
			}
			var decoded string
			rest, err := asn1.Unmarshal(e.Value, &decoded)
			if err != nil || len(rest) != 0 {
				if err == nil {
					err = errors.New("trailing bytes in DER-encoded string")
				}
				return "", err
			}
			hasV2 = true
			v2 = decoded
		}
	}
	if hasV1 && hasV2 && v1 != v2 {
		return "", fmt.Errorf("conflicting Fulcio v1 (%q) and v2 (%q) issuer extensions", v1, v2)
	}
	if hasV2 {
		return v2, nil
	}
	return v1, nil
}

func unmarshalOtherNameSANs(exts []pkix.Extension) ([]string, error) {
	var out []string
	oidSAN := oidSubjectAltName()
	oidOther := oidFulcioOtherName()
	for _, e := range exts {
		if !e.Id.Equal(oidSAN) {
			continue
		}
		var seq asn1.RawValue
		rest, err := asn1.Unmarshal(e.Value, &seq)
		if err != nil || len(rest) != 0 || !seq.IsCompound || seq.Tag != asn1.TagSequence || seq.Class != asn1.ClassUniversal {
			return nil, errors.New("malformed SubjectAltName extension")
		}
		cur := seq.Bytes
		for len(cur) > 0 {
			var gn asn1.RawValue
			cur, err = asn1.Unmarshal(cur, &gn)
			if err != nil {
				return nil, err
			}
			if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 {
				continue
			}
			var on fulcioOtherName
			r, err := asn1.UnmarshalWithParams(gn.FullBytes, &on, "tag:0")
			if err != nil || len(r) != 0 {
				return nil, errors.New("malformed OtherName SAN")
			}
			if !on.ID.Equal(oidOther) {
				return nil, fmt.Errorf("unexpected OtherName OID %v", on.ID)
			}
			out = append(out, on.Value)
		}
	}
	if len(out) > 1 {
		return nil, errors.New("multiple OtherName SANs in certificate")
	}
	return out, nil
}

// prepareFulcioLeafForVerify rejects certificates carrying the CT precertificate
// poison extension and clears SubjectAltName from UnhandledCriticalExtensions
// when Go's crypto/x509 left it unhandled solely because the leaf's only SAN is
// a valid Fulcio OtherName (RFC 5280 §4.1.2.6 empty-Subject critical SAN).
func prepareFulcioLeafForVerify(leaf *x509.Certificate) (*x509.Certificate, error) {
	if leaf == nil {
		return nil, errors.New("nil leaf certificate")
	}
	oidPoison := oidExtensionCTPoison()
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidPoison) {
			return nil, errors.New("certificate carries CT precertificate poison extension")
		}
	}
	oidSAN := oidSubjectAltName()
	if !slices.ContainsFunc(leaf.UnhandledCriticalExtensions, oidSAN.Equal) {
		return leaf, nil
	}
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidSAN) {
			continue
		}
		var seq asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &seq)
		if err != nil || len(rest) != 0 || !seq.IsCompound || seq.Tag != asn1.TagSequence || seq.Class != asn1.ClassUniversal {
			return nil, errors.New("malformed SubjectAltName extension")
		}
		cur := seq.Bytes
		for len(cur) > 0 {
			var gn asn1.RawValue
			cur, err = asn1.Unmarshal(cur, &gn)
			if err != nil {
				return nil, err
			}
			if gn.Class != asn1.ClassContextSpecific {
				return nil, fmt.Errorf("unexpected GeneralName class %d", gn.Class)
			}
			switch gn.Tag {
			case 0, 1, 2, 6, 7:
			default:
				return nil, fmt.Errorf("unsupported critical GeneralName tag %d", gn.Tag)
			}
		}
	}
	otherNames, err := unmarshalOtherNameSANs(leaf.Extensions)
	if err != nil {
		return nil, err
	}
	if len(otherNames) == 0 {
		return leaf, nil
	}
	cloned := *leaf
	filtered := make([]asn1.ObjectIdentifier, 0, len(leaf.UnhandledCriticalExtensions))
	for _, oid := range leaf.UnhandledCriticalExtensions {
		if !oid.Equal(oidSAN) {
			filtered = append(filtered, oid)
		}
	}
	cloned.UnhandledCriticalExtensions = filtered
	return &cloned, nil
}

// certIdentity extracts the OIDC issuer and all SANs (DNS, email, IP, URI, and
// Fulcio OtherName) from a verified Fulcio leaf certificate.
func certIdentity(leaf *x509.Certificate) (issuer string, subjects []string, err error) {
	if leaf == nil {
		return "", nil, errors.New("provenance: nil certificate")
	}
	iss, err := parseFulcioIssuer(leaf.Extensions)
	if err != nil {
		return "", nil, fmt.Errorf("provenance: parse fulcio extensions: %w", err)
	}
	var sans []string
	sans = append(sans, leaf.DNSNames...)
	sans = append(sans, leaf.EmailAddresses...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	for _, uri := range leaf.URIs {
		sans = append(sans, uri.String())
	}
	otherNames, err := unmarshalOtherNameSANs(leaf.Extensions)
	if err != nil {
		return "", nil, fmt.Errorf("provenance: parse OtherName SAN: %w", err)
	}
	sans = append(sans, otherNames...)
	return iss, sans, nil
}

func (c compiledIdentity) matchExtracted(iss string, subjects []string) (matchedSubject, issuer string, err error) {
	if iss == "" {
		return "", "", errors.New("provenance: certificate has no OIDC issuer extension")
	}
	if !c.issuer.match(iss) {
		return "", "", fmt.Errorf("%w: certificate issuer %q", ErrIdentityMismatch, iss)
	}
	for _, s := range subjects {
		if s != "" && c.subject.match(s) {
			return s, iss, nil
		}
	}
	return "", "", fmt.Errorf("%w: no certificate SAN %v matches", ErrIdentityMismatch, subjects)
}

func (c compiledIdentity) match(leaf *x509.Certificate) (matchedSubject, issuer string, err error) {
	iss, subjects, err := certIdentity(leaf)
	if err != nil {
		return "", "", err
	}
	return c.matchExtracted(iss, subjects)
}
