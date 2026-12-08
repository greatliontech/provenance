package provenance

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"
)

const (
	trustedRootMediaType01 = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
	trustedRootMediaType02 = "application/vnd.dev.sigstore.trustedroot+json;version=0.2"
)

type transparencyLog struct {
	BaseURL             string
	ID                  []byte
	ValidityPeriodStart time.Time
	ValidityPeriodEnd   time.Time
	HashFunc            crypto.Hash
	PublicKey           crypto.PublicKey
	SignatureHashFunc   crypto.Hash
	RSAPSS              bool
}

type fulcioAuthority struct {
	Root                *x509.Certificate
	rootPool            *x509.CertPool
	Intermediates       []*x509.Certificate
	ValidityPeriodStart time.Time
	ValidityPeriodEnd   time.Time
	URI                 string
}

func (ca *fulcioAuthority) rootCertPool() *x509.CertPool {
	if ca.rootPool != nil {
		return ca.rootPool
	}
	roots := x509.NewCertPool()
	if ca.Root != nil {
		roots.AddCert(ca.Root)
	}
	return roots
}

type timestampAuthority struct {
	Root                *x509.Certificate
	rootPool            *x509.CertPool
	Intermediates       []*x509.Certificate
	Leaf                *x509.Certificate
	ValidityPeriodStart time.Time
	ValidityPeriodEnd   time.Time
	URI                 string
}

func (tsa *timestampAuthority) rootCertPool() *x509.CertPool {
	if tsa.rootPool != nil {
		return tsa.rootPool
	}
	roots := x509.NewCertPool()
	if tsa.Root != nil {
		roots.AddCert(tsa.Root)
	}
	return roots
}

// TrustedRoot is a pinned sigstore TUF trusted root plus the digest of
// the exact bytes it was loaded from. The digest is computed over the
// raw bytes before parsing — a parse round-trip is not canonical, so
// only the raw bytes are a stable identity (REQ-root-pinned-bytes) —
// and rides into every VerifiedIdentity produced against this root.
//
// The fields are unexported so the parsed root and its digest can never
// diverge: ParseTrustedRoot and LoadTrustedRoot are the sole producers.
// The zero value is unusable and rejected by every verification entry point.
type TrustedRoot struct {
	initialized            bool
	digest                 string // "sha256:<hex>" of the raw bytes
	certificateAuthorities []fulcioAuthority
	rekorLogs              map[string]*transparencyLog
	ctLogs                 map[string]*transparencyLog
	timestampAuthorities   []*timestampAuthority
}

func (t *TrustedRoot) valid() bool {
	return t != nil && t.initialized
}

// Digest returns the "sha256:<hex>" digest of the exact raw bytes this
// root was parsed from (REQ-root-pinned-bytes).
func (t *TrustedRoot) Digest() string {
	if t == nil {
		return ""
	}
	return t.digest
}

type trustedRootJSON struct {
	MediaType              string                        `json:"mediaType"`
	Tlogs                  []transparencyLogInstanceJSON `json:"tlogs"`
	CertificateAuthorities []certificateAuthorityJSON    `json:"certificateAuthorities"`
	Ctlogs                 []transparencyLogInstanceJSON `json:"ctlogs"`
	TimestampAuthorities   []certificateAuthorityJSON    `json:"timestampAuthorities"`
}

type transparencyLogInstanceJSON struct {
	BaseURL       string         `json:"baseUrl"`
	HashAlgorithm string         `json:"hashAlgorithm"`
	PublicKey     *publicKeyJSON `json:"publicKey"`
	LogID         *logIDJSON     `json:"logId"`
}

type publicKeyJSON struct {
	RawBytes   string         `json:"rawBytes"`
	KeyDetails string         `json:"keyDetails"`
	ValidFor   *timeRangeJSON `json:"validFor"`
}

type logIDJSON struct {
	KeyID string `json:"keyId"`
}

type certificateAuthorityJSON struct {
	URI       string         `json:"uri"`
	CertChain *certChainJSON `json:"certChain"`
	ValidFor  *timeRangeJSON `json:"validFor"`
}

type certChainJSON struct {
	Certificates []certBytesJSON `json:"certificates"`
}

type certBytesJSON struct {
	RawBytes string `json:"rawBytes"`
}

type timeRangeJSON struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// ParseTrustedRoot pins and parses trusted-root bytes. Fully offline:
// the bytes are the trust anchor, with no TUF refresh of any kind.
func ParseTrustedRoot(raw []byte) (*TrustedRoot, error) {
	sum := sha256.Sum256(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	var doc trustedRootJSON
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("provenance: parse trusted root: %w", err)
	}
	if tok, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("provenance: parse trusted root: unexpected trailing token %v (%v)", tok, err)
	}
	if doc.MediaType != trustedRootMediaType01 && doc.MediaType != trustedRootMediaType02 {
		return nil, fmt.Errorf("provenance: parse trusted root: unsupported media type %q", doc.MediaType)
	}

	rekorLogs, err := parseTransparencyLogsJSON(doc.Tlogs, "tlog")
	if err != nil {
		return nil, fmt.Errorf("provenance: parse trusted root: %w", err)
	}
	ctLogs, err := parseTransparencyLogsJSON(doc.Ctlogs, "ctlog")
	if err != nil {
		return nil, fmt.Errorf("provenance: parse trusted root: %w", err)
	}
	cas, err := parseFulcioAuthoritiesJSON(doc.CertificateAuthorities)
	if err != nil {
		return nil, fmt.Errorf("provenance: parse trusted root: %w", err)
	}
	tsas, err := parseTimestampAuthoritiesJSON(doc.TimestampAuthorities)
	if err != nil {
		return nil, fmt.Errorf("provenance: parse trusted root: %w", err)
	}

	return &TrustedRoot{
		initialized:            true,
		digest:                 "sha256:" + hex.EncodeToString(sum[:]),
		certificateAuthorities: cas,
		rekorLogs:              rekorLogs,
		ctLogs:                 ctLogs,
		timestampAuthorities:   tsas,
	}, nil
}

// LoadTrustedRoot reads and pins the trusted root at path.
func LoadTrustedRoot(path string) (*TrustedRoot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("provenance: read trusted root %q: %w", path, err)
	}
	tr, err := ParseTrustedRoot(raw)
	if err != nil {
		return nil, fmt.Errorf("provenance: trusted root %q: %w", path, err)
	}
	return tr, nil
}

func parseOptionalTimeRange(tr *timeRangeJSON) (start, end time.Time, err error) {
	if tr == nil {
		return time.Time{}, time.Time{}, nil
	}
	if tr.Start != "" {
		start, err = time.Parse(time.RFC3339Nano, tr.Start)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid start time %q: %w", tr.Start, err)
		}
	}
	if tr.End != "" {
		end, err = time.Parse(time.RFC3339Nano, tr.End)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid end time %q: %w", tr.End, err)
		}
	}
	if !start.IsZero() && !end.IsZero() && end.Before(start) {
		return time.Time{}, time.Time{}, errors.New("validity end precedes start")
	}
	return start, end, nil
}

func parseTransparencyLogsJSON(instances []transparencyLogInstanceJSON, label string) (map[string]*transparencyLog, error) {
	out := make(map[string]*transparencyLog, len(instances))
	for _, inst := range instances {
		if inst.HashAlgorithm != "SHA2_256" {
			return nil, fmt.Errorf("unsupported %s hash algorithm %q", label, inst.HashAlgorithm)
		}
		if inst.LogID == nil || inst.LogID.KeyID == "" {
			return nil, fmt.Errorf("%s missing logId.keyId", label)
		}
		keyID, err := base64.StdEncoding.DecodeString(inst.LogID.KeyID)
		if err != nil || len(keyID) == 0 {
			return nil, fmt.Errorf("%s invalid logId.keyId", label)
		}
		if inst.PublicKey == nil || inst.PublicKey.RawBytes == "" {
			return nil, fmt.Errorf("%s missing publicKey.rawBytes", label)
		}
		rawPub, err := base64.StdEncoding.DecodeString(inst.PublicKey.RawBytes)
		if err != nil || len(rawPub) == 0 {
			return nil, fmt.Errorf("%s invalid publicKey.rawBytes", label)
		}
		if inst.PublicKey.ValidFor == nil || inst.PublicKey.ValidFor.Start == "" {
			return nil, fmt.Errorf("%s missing publicKey.validFor.start", label)
		}
		start, end, err := parseOptionalTimeRange(inst.PublicKey.ValidFor)
		if err != nil {
			return nil, fmt.Errorf("%s validFor: %w", label, err)
		}
		pub, sigHash, rsaPSS, err := parseTrustedPublicKey(rawPub, inst.PublicKey.KeyDetails)
		if err != nil {
			return nil, fmt.Errorf("%s publicKey (%s): %w", label, inst.BaseURL, err)
		}
		hexID := hex.EncodeToString(keyID)
		if _, dup := out[hexID]; dup {
			return nil, fmt.Errorf("duplicate %s logId.keyId %s", label, hexID)
		}
		out[hexID] = &transparencyLog{
			BaseURL:             inst.BaseURL,
			ID:                  keyID,
			ValidityPeriodStart: start,
			ValidityPeriodEnd:   end,
			HashFunc:            crypto.SHA256,
			PublicKey:           pub,
			SignatureHashFunc:   sigHash,
			RSAPSS:              rsaPSS,
		}
	}
	return out, nil
}

func parseTrustedPublicKey(raw []byte, details string) (crypto.PublicKey, crypto.Hash, bool, error) {
	switch details {
	case "PKIX_ECDSA_P256_SHA_256", "PKIX_ECDSA_P384_SHA_384", "PKIX_ECDSA_P521_SHA_512":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, 0, false, err
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, 0, false, fmt.Errorf("expected ECDSA public key for %s, got %T", details, pub)
		}
		switch details {
		case "PKIX_ECDSA_P256_SHA_256":
			if ec.Curve != elliptic.P256() {
				return nil, 0, false, errors.New("ECDSA curve does not match P-256")
			}
			return ec, crypto.SHA256, false, nil
		case "PKIX_ECDSA_P384_SHA_384":
			if ec.Curve != elliptic.P384() {
				return nil, 0, false, errors.New("ECDSA curve does not match P-384")
			}
			return ec, crypto.SHA384, false, nil
		default:
			if ec.Curve != elliptic.P521() {
				return nil, 0, false, errors.New("ECDSA curve does not match P-521")
			}
			return ec, crypto.SHA512, false, nil
		}
	case "PKIX_ED25519", "PKIX_ED25519_PH":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, 0, false, err
		}
		ed, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, 0, false, fmt.Errorf("expected Ed25519 public key for %s, got %T", details, pub)
		}
		if details == "PKIX_ED25519_PH" {
			return ed, crypto.SHA512, false, nil
		}
		return ed, 0, false, nil
	case "PKIX_RSA_PKCS1V15_2048_SHA256", "PKIX_RSA_PKCS1V15_3072_SHA256", "PKIX_RSA_PKCS1V15_4096_SHA256":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, 0, false, err
		}
		rk, ok := pub.(*rsa.PublicKey)
		wantBits := expectedRSABitLen(details)
		if !ok || rk.N == nil || rk.N.BitLen() != wantBits {
			return nil, 0, false, fmt.Errorf("invalid RSA public key for %s", details)
		}
		return rk, crypto.SHA256, false, nil
	case "PKIX_RSA_PSS_2048_SHA256", "PKIX_RSA_PSS_3072_SHA256", "PKIX_RSA_PSS_4096_SHA256":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, 0, false, err
		}
		rk, ok := pub.(*rsa.PublicKey)
		wantBits := expectedRSABitLen(details)
		if !ok || rk.N == nil || rk.N.BitLen() != wantBits {
			return nil, 0, false, fmt.Errorf("invalid RSA-PSS public key for %s", details)
		}
		return rk, crypto.SHA256, true, nil
	case "PKCS1_RSA_PKCS1V5":
		rk, err := x509.ParsePKCS1PublicKey(raw)
		if err != nil {
			return nil, 0, false, err
		}
		if rk.N.BitLen() < pkixRSAMinimumBits {
			return nil, 0, false, errors.New("RSA public key below 2048-bit minimum")
		}
		return rk, crypto.SHA256, false, nil
	default:
		return nil, 0, false, fmt.Errorf("unsupported keyDetails %q", details)
	}
}

func expectedRSABitLen(details string) int {
	switch details {
	case "PKIX_RSA_PKCS1V15_2048_SHA256", "PKIX_RSA_PSS_2048_SHA256":
		return 2048
	case "PKIX_RSA_PKCS1V15_3072_SHA256", "PKIX_RSA_PSS_3072_SHA256":
		return 3072
	case "PKIX_RSA_PKCS1V15_4096_SHA256", "PKIX_RSA_PSS_4096_SHA256":
		return 4096
	default:
		return 0
	}
}

func parseCertChainJSON(chain *certChainJSON) ([]*x509.Certificate, error) {
	if chain == nil || len(chain.Certificates) == 0 {
		return nil, errors.New("certificate authority missing certChain.certificates")
	}
	certs := make([]*x509.Certificate, 0, len(chain.Certificates))
	for _, entry := range chain.Certificates {
		der, err := base64.StdEncoding.DecodeString(entry.RawBytes)
		if err != nil || len(der) == 0 {
			return nil, errors.New("invalid base64 certificate in certChain")
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, nil
}

func parseFulcioAuthoritiesJSON(cas []certificateAuthorityJSON) ([]fulcioAuthority, error) {
	out := make([]fulcioAuthority, 0, len(cas))
	for _, ca := range cas {
		certs, err := parseCertChainJSON(ca.CertChain)
		if err != nil {
			return nil, fmt.Errorf("certificateAuthority (%s): %w", ca.URI, err)
		}
		start, end, err := parseOptionalTimeRange(ca.ValidFor)
		if err != nil {
			return nil, fmt.Errorf("certificateAuthority (%s) validFor: %w", ca.URI, err)
		}
		root := certs[len(certs)-1]
		rootPool := x509.NewCertPool()
		rootPool.AddCert(root)
		out = append(out, fulcioAuthority{
			Root:                root,
			rootPool:            rootPool,
			Intermediates:       certs[:len(certs)-1],
			ValidityPeriodStart: start,
			ValidityPeriodEnd:   end,
			URI:                 ca.URI,
		})
	}
	return out, nil
}

func parseTimestampAuthoritiesJSON(tsas []certificateAuthorityJSON) ([]*timestampAuthority, error) {
	out := make([]*timestampAuthority, 0, len(tsas))
	for _, ca := range tsas {
		certs, err := parseCertChainJSON(ca.CertChain)
		if err != nil {
			return nil, fmt.Errorf("timestampAuthority (%s): %w", ca.URI, err)
		}
		start, end, err := parseOptionalTimeRange(ca.ValidFor)
		if err != nil {
			return nil, fmt.Errorf("timestampAuthority (%s) validFor: %w", ca.URI, err)
		}
		tsa := &timestampAuthority{
			ValidityPeriodStart: start,
			ValidityPeriodEnd:   end,
			URI:                 ca.URI,
		}
		for i, c := range certs {
			switch {
			case i == 0 && !c.IsCA:
				tsa.Leaf = c
				if len(certs) == 1 {
					tsa.Root = c
				}
			case i < len(certs)-1:
				tsa.Intermediates = append(tsa.Intermediates, c)
			case i == len(certs)-1:
				tsa.Root = c
			}
		}
		if tsa.Root != nil {
			tsa.rootPool = x509.NewCertPool()
			tsa.rootPool.AddCert(tsa.Root)
		}
		out = append(out, tsa)
	}
	return out, nil
}

// chainMatchesPinnedIntermediates ensures that when a pinned authority declares
// intermediate CA certificates, any verified path from leaf to root traverses
// that exact intermediate chain above any leaf/sub-intermediate certificates,
// preventing sibling or direct-root bypasses.
func chainMatchesPinnedIntermediates(chain []*x509.Certificate, pinned []*x509.Certificate) bool {
	if len(pinned) == 0 {
		return true
	}
	if len(chain) < 2+len(pinned) {
		return false
	}
	got := chain[len(chain)-1-len(pinned) : len(chain)-1]
	return slices.EqualFunc(got, pinned, (*x509.Certificate).Equal)
}

func (t *TrustedRoot) isOutOfWindowFulcioIntermediate(cert *x509.Certificate, at time.Time) bool {
	pinnedAnywhere := false
	validSomewhere := false
	for _, ca := range t.certificateAuthorities {
		inCA := false
		for _, ic := range ca.Intermediates {
			if ic != nil && ic.Equal(cert) {
				inCA = true
				break
			}
		}
		if !inCA {
			continue
		}
		pinnedAnywhere = true
		if (ca.ValidityPeriodStart.IsZero() || !at.Before(ca.ValidityPeriodStart)) &&
			(ca.ValidityPeriodEnd.IsZero() || !at.After(ca.ValidityPeriodEnd)) {
			validSomewhere = true
		}
	}
	return pinnedAnywhere && !validSomewhere
}

func (t *TrustedRoot) isOutOfWindowTSACert(cert *x509.Certificate, at time.Time) bool {
	pinnedAnywhere := false
	validSomewhere := false
	for _, tsa := range t.timestampAuthorities {
		inTSA := tsa.Leaf != nil && tsa.Leaf.Equal(cert)
		if !inTSA {
			for _, ic := range tsa.Intermediates {
				if ic != nil && ic.Equal(cert) {
					inTSA = true
					break
				}
			}
		}
		if !inTSA {
			continue
		}
		pinnedAnywhere = true
		if (tsa.ValidityPeriodStart.IsZero() || !at.Before(tsa.ValidityPeriodStart)) &&
			(tsa.ValidityPeriodEnd.IsZero() || !at.After(tsa.ValidityPeriodEnd)) {
			validSomewhere = true
		}
	}
	return pinnedAnywhere && !validSomewhere
}

// verifyFulcioChain verifies leaf at leaf.NotBefore against each pinned Fulcio
// authority's root and intermediate chain without signed-time authority-window
// filtering (certificate-only git verification, REQ-verify-cert-chain).
func (t *TrustedRoot) verifyFulcioChain(leaf *x509.Certificate, extra []*x509.Certificate) error {
	var at time.Time
	if leaf != nil {
		at = leaf.NotBefore
	}
	_, err := t.verifyFulcioChains(leaf, extra, at, false)
	return err
}

// verifyFulcioAt verifies leaf against Fulcio certificate authorities whose
// configured validity period covers at, returning all verified chains.
func (t *TrustedRoot) verifyFulcioAt(leaf *x509.Certificate, extra []*x509.Certificate, at time.Time) ([][]*x509.Certificate, error) {
	return t.verifyFulcioChains(leaf, extra, at, true)
}

func (t *TrustedRoot) verifyFulcioChains(leaf *x509.Certificate, extra []*x509.Certificate, at time.Time, checkAuthorityWindow bool) ([][]*x509.Certificate, error) {
	if len(t.certificateAuthorities) == 0 {
		return nil, errors.New("provenance: trusted root has no Fulcio certificate authorities")
	}
	hasUsableRoot := false
	for _, ca := range t.certificateAuthorities {
		if ca.Root != nil {
			hasUsableRoot = true
			break
		}
	}
	if !hasUsableRoot {
		return nil, errors.New("provenance: no usable Fulcio root certificates in trusted root")
	}
	preparedLeaf, err := prepareFulcioLeafForVerify(leaf)
	if err != nil {
		return nil, fmt.Errorf("provenance: certificate chain: %w", err)
	}
	var allChains [][]*x509.Certificate
	var errs []error
	for _, ca := range t.certificateAuthorities {
		if ca.Root == nil {
			continue
		}
		if checkAuthorityWindow {
			if !ca.ValidityPeriodStart.IsZero() && at.Before(ca.ValidityPeriodStart) {
				errs = append(errs, fmt.Errorf("before Fulcio authority validity start %s", ca.ValidityPeriodStart.UTC().Format(time.RFC3339)))
				continue
			}
			if !ca.ValidityPeriodEnd.IsZero() && at.After(ca.ValidityPeriodEnd) {
				errs = append(errs, fmt.Errorf("after Fulcio authority validity end %s", ca.ValidityPeriodEnd.UTC().Format(time.RFC3339)))
				continue
			}
		}
		roots := ca.rootCertPool()
		intermediates := x509.NewCertPool()
		for _, ic := range ca.Intermediates {
			if ic != nil {
				intermediates.AddCert(ic)
			}
		}
		for _, c := range extra {
			if c == nil || c.Equal(leaf) {
				continue
			}
			if checkAuthorityWindow && t.isOutOfWindowFulcioIntermediate(c, at) {
				continue
			}
			intermediates.AddCert(c)
		}
		chains, err := preparedLeaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   at,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		matchedCA := 0
		for _, ch := range chains {
			if chainMatchesPinnedIntermediates(ch, ca.Intermediates) {
				fixed := slices.Clone(ch)
				fixed[0] = leaf
				allChains = append(allChains, fixed)
				matchedCA++
			}
		}
		if matchedCA == 0 {
			errs = append(errs, errors.New("certificate chain did not traverse authority's pinned intermediate CA"))
		}
	}
	if len(allChains) == 0 {
		return nil, fmt.Errorf("provenance: certificate chain: %w", errors.Join(errs...))
	}
	return allChains, nil
}
