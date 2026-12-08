package provenance

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

const errAttrNotFound Error = "attribute not found"

func oidData() asn1.ObjectIdentifier              { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1} }
func oidSignedData() asn1.ObjectIdentifier        { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2} }
func oidTSTInfo() asn1.ObjectIdentifier           { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4} }
func oidAttrContentType() asn1.ObjectIdentifier   { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3} }
func oidAttrMsgDigest() asn1.ObjectIdentifier     { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4} }
func oidAttrSigningCertV1() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12} }
func oidAttrSigningCert() asn1.ObjectIdentifier   { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47} }

func oidDigestSHA256() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1} }
func oidDigestSHA384() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2} }
func oidDigestSHA512() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3} }

func oidPubKeyRSA() asn1.ObjectIdentifier     { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1} }
func oidRSASHA256() asn1.ObjectIdentifier     { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11} }
func oidRSASHA384() asn1.ObjectIdentifier     { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12} }
func oidRSASHA512() asn1.ObjectIdentifier     { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13} }
func oidPubKeyECDSA() asn1.ObjectIdentifier   { return asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1} }
func oidECDSASHA256() asn1.ObjectIdentifier   { return asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2} }
func oidECDSASHA384() asn1.ObjectIdentifier   { return asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3} }
func oidECDSASHA512() asn1.ObjectIdentifier   { return asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4} }
func oidPubKeyEd25519() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 101, 112} }

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue `asn1:"set"`
	EncapContentInfo cmsEncapsulatedContentInfo
	Certificates     asn1.RawValue   `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue   `asn1:"optional,tag:1"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsEncapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      []cmsAttribute `asn1:"optional,set,tag:1"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type cmsIssuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type essSigningCertificateV2 struct {
	Certs    []essCertIDv2 `asn1:"sequence"`
	Policies asn1.RawValue `asn1:"optional"`
}

type essCertIDv2 struct {
	HashAlgorithm pkix.AlgorithmIdentifier `asn1:"optional"`
	CertHash      []byte
	IssuerSerial  asn1.RawValue `asn1:"optional"`
}

func hashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidDigestSHA256()):
		return crypto.SHA256, nil
	case oid.Equal(oidDigestSHA384()):
		return crypto.SHA384, nil
	case oid.Equal(oidDigestSHA512()):
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported digest OID %v", oid)
	}
}

func sigHashFromAlgorithms(digestOID, sigOID asn1.ObjectIdentifier, pub crypto.PublicKey) (crypto.Hash, error) {
	dh, err := hashFromOID(digestOID)
	if err != nil {
		return 0, err
	}
	switch {
	case sigOID.Equal(oidPubKeyECDSA()):
		if _, ok := pub.(*ecdsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires ECDSA public key, got %T", sigOID, pub)
		}
		return dh, nil
	case sigOID.Equal(oidPubKeyRSA()):
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires RSA public key, got %T", sigOID, pub)
		}
		return dh, nil
	case sigOID.Equal(oidPubKeyEd25519()):
		if _, ok := pub.(ed25519.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires Ed25519 public key, got %T", sigOID, pub)
		}
		return 0, nil
	case sigOID.Equal(oidECDSASHA256()):
		if _, ok := pub.(*ecdsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires ECDSA public key, got %T", sigOID, pub)
		}
		return crypto.SHA256, nil
	case sigOID.Equal(oidECDSASHA384()):
		if _, ok := pub.(*ecdsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires ECDSA public key, got %T", sigOID, pub)
		}
		return crypto.SHA384, nil
	case sigOID.Equal(oidECDSASHA512()):
		if _, ok := pub.(*ecdsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires ECDSA public key, got %T", sigOID, pub)
		}
		return crypto.SHA512, nil
	case sigOID.Equal(oidRSASHA256()):
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires RSA public key, got %T", sigOID, pub)
		}
		return crypto.SHA256, nil
	case sigOID.Equal(oidRSASHA384()):
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires RSA public key, got %T", sigOID, pub)
		}
		return crypto.SHA384, nil
	case sigOID.Equal(oidRSASHA512()):
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return 0, fmt.Errorf("CMS signature OID %v requires RSA public key, got %T", sigOID, pub)
		}
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported CMS signature OID %v", sigOID)
	}
}

// parseSignedData decodes a CMS ContentInfo DER blob into its SignedData.
func parseSignedData(der []byte) (*cmsSignedData, error) {
	var ci cmsContentInfo
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil || len(rest) != 0 {
		if err == nil {
			err = errors.New("trailing bytes after ContentInfo")
		}
		return nil, fmt.Errorf("provenance: parse CMS: %w", err)
	}
	if !ci.ContentType.Equal(oidSignedData()) {
		return nil, fmt.Errorf("provenance: CMS signed-data: unexpected content type %v", ci.ContentType)
	}
	if ci.Content.Class != asn1.ClassContextSpecific || ci.Content.Tag != 0 || !ci.Content.IsCompound {
		return nil, errors.New("provenance: CMS signed-data: malformed ContentInfo [0] wrapper")
	}
	var sd cmsSignedData
	rest, err = asn1.Unmarshal(ci.Content.Bytes, &sd)
	if err != nil || len(rest) != 0 {
		if err == nil {
			err = errors.New("trailing bytes after SignedData")
		}
		return nil, fmt.Errorf("provenance: CMS signed-data: %w", err)
	}
	return &sd, nil
}

// parseCMS extracts the sole SignerInfo from a CMS signature's DER.
func parseCMS(der []byte) (cmsSignerInfo, error) {
	sd, err := parseSignedData(der)
	if err != nil {
		return cmsSignerInfo{}, err
	}
	if len(sd.SignerInfos) == 0 {
		return cmsSignerInfo{}, errors.New("provenance: no signers in signature")
	}
	if len(sd.SignerInfos) != 1 {
		return cmsSignerInfo{}, fmt.Errorf("provenance: %d signers in signature, want 1", len(sd.SignerInfos))
	}
	return sd.SignerInfos[0], nil
}

// cmsCertificates extracts all X.509 certificates carried in a CMS signature's DER.
func cmsCertificates(der []byte) ([]*x509.Certificate, error) {
	sd, err := parseSignedData(der)
	if err != nil {
		return nil, err
	}
	return sd.x509Certificates()
}

func (sd *cmsSignedData) x509Certificates() ([]*x509.Certificate, error) {
	if len(sd.Certificates.FullBytes) == 0 {
		return nil, nil
	}
	if sd.Certificates.Class != asn1.ClassContextSpecific || sd.Certificates.Tag != 0 || !sd.Certificates.IsCompound {
		return nil, errors.New("provenance: CMS certificates: malformed [0] IMPLICIT wrapper")
	}
	var certs []*x509.Certificate
	rest := sd.Certificates.Bytes
	for len(rest) > 0 {
		var raw asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &raw)
		if err != nil {
			return nil, fmt.Errorf("provenance: CMS certificates: %w", err)
		}
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("provenance: CMS certificates: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func (si *cmsSignerInfo) findCertificate(certs []*x509.Certificate) (*x509.Certificate, error) {
	switch {
	case si.SID.Class == asn1.ClassUniversal && si.SID.Tag == asn1.TagSequence:
		var ias cmsIssuerAndSerial
		rest, err := asn1.Unmarshal(si.SID.FullBytes, &ias)
		if err != nil || len(rest) != 0 || ias.SerialNumber == nil {
			return nil, errors.New("malformed CMS IssuerAndSerialNumber")
		}
		for _, c := range certs {
			if c != nil && bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) && c.SerialNumber.Cmp(ias.SerialNumber) == 0 {
				return c, nil
			}
		}
		return nil, errors.New("signer certificate not found by issuer and serial")
	case si.SID.Class == asn1.ClassContextSpecific && si.SID.Tag == 0 && !si.SID.IsCompound:
		if len(si.SID.Bytes) == 0 {
			return nil, errors.New("empty CMS SubjectKeyIdentifier")
		}
		for _, c := range certs {
			if c != nil && len(c.SubjectKeyId) > 0 && bytes.Equal(c.SubjectKeyId, si.SID.Bytes) {
				return c, nil
			}
		}
		return nil, errors.New("signer certificate not found by SubjectKeyIdentifier")
	default:
		return nil, fmt.Errorf("unsupported CMS SignerIdentifier tag (%d, %d)", si.SID.Class, si.SID.Tag)
	}
}

func (si *cmsSignerInfo) marshaledSignedAttrs() ([]byte, []cmsAttribute, error) {
	if len(si.SignedAttrs.FullBytes) == 0 {
		return nil, nil, errors.New("missing CMS SignedAttrs")
	}
	if si.SignedAttrs.Class != asn1.ClassContextSpecific || si.SignedAttrs.Tag != 0 || !si.SignedAttrs.IsCompound {
		return nil, nil, errors.New("malformed CMS SignedAttrs tag")
	}
	var attrs []cmsAttribute
	rest := si.SignedAttrs.Bytes
	for len(rest) > 0 {
		var attr cmsAttribute
		var err error
		rest, err = asn1.Unmarshal(rest, &attr)
		if err != nil {
			return nil, nil, err
		}
		attrs = append(attrs, attr)
	}
	if len(attrs) == 0 {
		return nil, nil, errors.New("empty CMS SignedAttrs")
	}
	derSet, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      si.SignedAttrs.Bytes,
	})
	if err != nil {
		return nil, nil, err
	}
	return derSet, attrs, nil
}

func singleAttrValueBytes(attrs []cmsAttribute, oid asn1.ObjectIdentifier) (asn1.RawValue, error) {
	var matched *cmsAttribute
	for i := range attrs {
		if attrs[i].Type.Equal(oid) {
			if matched != nil {
				return asn1.RawValue{}, fmt.Errorf("duplicate attribute %v", oid)
			}
			matched = &attrs[i]
		}
	}
	if matched == nil {
		return asn1.RawValue{}, fmt.Errorf("%w: %v", errAttrNotFound, oid)
	}
	var val asn1.RawValue
	rest, err := asn1.Unmarshal(matched.Values.Bytes, &val)
	if err != nil {
		return asn1.RawValue{}, err
	}
	if len(rest) != 0 {
		return asn1.RawValue{}, fmt.Errorf("attribute %v has multiple values", oid)
	}
	return val, nil
}

func unmarshalAttribute(attrs []cmsAttribute, oid asn1.ObjectIdentifier, target any) error {
	rv, err := singleAttrValueBytes(attrs, oid)
	if err != nil {
		return fmt.Errorf("get oid: %w", err)
	}
	rest, err := asn1.Unmarshal(rv.FullBytes, target)
	if err != nil || len(rest) != 0 {
		if err == nil {
			err = errors.New("trailing bytes in attribute value")
		}
		return fmt.Errorf("asn1.unmarshal(%v): %w", oid, err)
	}
	return nil
}

func verifyESSCertIDv2Presence(attrs []cmsAttribute, signer *x509.Certificate) (bool, error) {
	rv, err := singleAttrValueBytes(attrs, oidAttrSigningCert())
	if err != nil {
		if errors.Is(err, errAttrNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("SigningCertificateV2 attribute: %w", err)
	}
	var sc essSigningCertificateV2
	rest, err := asn1.Unmarshal(rv.FullBytes, &sc)
	if err != nil || len(rest) != 0 || len(sc.Certs) == 0 {
		return false, errors.New("malformed SigningCertificateV2 attribute")
	}
	h := crypto.SHA256
	if len(sc.Certs[0].HashAlgorithm.Algorithm) > 0 {
		h, err = hashFromOID(sc.Certs[0].HashAlgorithm.Algorithm)
		if err != nil {
			return false, err
		}
	}
	want, err := hashBytes(h, signer.Raw)
	if err != nil {
		return false, err
	}
	if subtle.ConstantTimeCompare(want, sc.Certs[0].CertHash) != 1 {
		return false, errors.New("SigningCertificateV2 hash does not match signer certificate")
	}
	return true, nil
}

func verifyESSCertIDv2(attrs []cmsAttribute, signer *x509.Certificate) error {
	_, err := verifyESSCertIDv2Presence(attrs, signer)
	return err
}

func verifySigningCertAttrs(attrs []cmsAttribute, signer *x509.Certificate, required bool) error {
	hasV2, err := verifyESSCertIDv2Presence(attrs, signer)
	if err != nil {
		return err
	}
	if required && !hasV2 {
		if _, err := singleAttrValueBytes(attrs, oidAttrSigningCertV1()); !errors.Is(err, errAttrNotFound) {
			return errors.New("RFC 3161 TimeStampToken uses SHA-1 SigningCertificate without SigningCertificateV2")
		}
		return errors.New("CMS signature missing required SigningCertificateV2 attribute")
	}
	return nil
}

// verifyCMS verifies a CMS SignedData structure either as a detached signature
// over externalPayload (detached=true) or over its encapsulated content
// (detached=false), returning the verified signer certificate, the encapsulated
// content bytes, and the embedded X.509 certificates.
func verifyCMS(der, externalPayload []byte, detached bool, wantContentType asn1.ObjectIdentifier, fallbackCerts []*x509.Certificate) (*x509.Certificate, []byte, []*x509.Certificate, error) {
	signer, content, embeddedCerts, _, _, err := verifyCMSDetailed(der, externalPayload, detached, wantContentType, fallbackCerts)
	return signer, content, embeddedCerts, err
}

func verifyCMSDetailed(der, externalPayload []byte, detached bool, wantContentType asn1.ObjectIdentifier, fallbackCerts []*x509.Certificate) (*x509.Certificate, []byte, []*x509.Certificate, []byte, cmsSignerInfo, error) {
	sd, err := parseSignedData(der)
	if err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}
	if len(sd.SignerInfos) == 0 {
		return nil, nil, nil, nil, cmsSignerInfo{}, errors.New("no signers in signature")
	}
	if len(sd.SignerInfos) != 1 {
		return nil, nil, nil, nil, cmsSignerInfo{}, fmt.Errorf("%d signers in signature, want 1", len(sd.SignerInfos))
	}
	if !sd.EncapContentInfo.EContentType.Equal(wantContentType) {
		return nil, nil, nil, nil, cmsSignerInfo{}, fmt.Errorf("unexpected CMS content type %v, want %v", sd.EncapContentInfo.EContentType, wantContentType)
	}
	var content []byte
	if detached {
		if len(sd.EncapContentInfo.EContent.FullBytes) != 0 {
			return nil, nil, nil, nil, cmsSignerInfo{}, errors.New("detached CMS signature carries embedded content")
		}
		content = externalPayload
	} else {
		if sd.EncapContentInfo.EContent.Class != asn1.ClassContextSpecific || sd.EncapContentInfo.EContent.Tag != 0 || !sd.EncapContentInfo.EContent.IsCompound || len(sd.EncapContentInfo.EContent.Bytes) == 0 {
			return nil, nil, nil, nil, cmsSignerInfo{}, errors.New("attached CMS signature carries no content")
		}
		rest, err := asn1.Unmarshal(sd.EncapContentInfo.EContent.Bytes, &content)
		if err != nil || len(rest) != 0 {
			return nil, nil, nil, nil, cmsSignerInfo{}, errors.New("malformed encapsulated CMS content")
		}
	}

	embeddedCerts, err := sd.x509Certificates()
	if err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}
	candidateCerts := embeddedCerts
	if len(fallbackCerts) > 0 {
		candidateCerts = append(slices.Clone(embeddedCerts), fallbackCerts...)
	}
	if len(candidateCerts) == 0 {
		return nil, nil, nil, nil, cmsSignerInfo{}, errors.New("no certificates in CMS signature")
	}

	si := &sd.SignerInfos[0]
	signer, err := si.findCertificate(candidateCerts)
	if err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}

	digestHash, err := hashFromOID(si.DigestAlgorithm.Algorithm)
	if err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}
	sigHash, err := sigHashFromAlgorithms(si.DigestAlgorithm.Algorithm, si.SignatureAlgorithm.Algorithm, signer.PublicKey)
	if err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}

	signedBytes, signedAttrs, err := si.marshaledSignedAttrs()
	if err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}
	var attrCT asn1.ObjectIdentifier
	if err := unmarshalAttribute(signedAttrs, oidAttrContentType(), &attrCT); err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, fmt.Errorf("content-type attribute: %w", err)
	}
	if !attrCT.Equal(wantContentType) {
		return nil, nil, nil, nil, cmsSignerInfo{}, fmt.Errorf("signed content-type %v does not match %v", attrCT, wantContentType)
	}
	var attrDigest []byte
	if err := unmarshalAttribute(signedAttrs, oidAttrMsgDigest(), &attrDigest); err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, fmt.Errorf("message-digest attribute: %w", err)
	}
	computedDigest, err := hashBytes(digestHash, content)
	if err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}
	if subtle.ConstantTimeCompare(computedDigest, attrDigest) != 1 {
		return nil, nil, nil, nil, cmsSignerInfo{}, errors.New("invalid message digest")
	}
	if err := verifySigningCertAttrs(signedAttrs, signer, wantContentType.Equal(oidTSTInfo())); err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}
	if err := verifyPublicKeySignature(signer.PublicKey, signedBytes, si.Signature, sigHash, false); err != nil {
		return nil, nil, nil, nil, cmsSignerInfo{}, err
	}
	return signer, content, embeddedCerts, signedBytes, *si, nil
}

// RFC 3161 Time-Stamp Protocol (TSP) structures.
type rfc3161TimeStampResp struct {
	Status         rfc3161PKIStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

type rfc3161PKIStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

type rfc3161MessageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type parsedTSTInfo struct {
	HashAlgorithm crypto.Hash
	HashedMessage []byte
	GenTime       time.Time
}

func parseTSTInfo(der []byte) (parsedTSTInfo, error) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return parsedTSTInfo{}, errors.New("malformed TSTInfo sequence")
	}
	cur := outer.Bytes
	var version int
	cur, err = asn1.Unmarshal(cur, &version)
	if err != nil || version != 1 {
		return parsedTSTInfo{}, fmt.Errorf("unsupported TSTInfo version %d", version)
	}
	var policy asn1.ObjectIdentifier
	cur, err = asn1.Unmarshal(cur, &policy)
	if err != nil || len(policy) == 0 {
		return parsedTSTInfo{}, errors.New("malformed TSTInfo policy OID")
	}
	var imprint rfc3161MessageImprint
	cur, err = asn1.Unmarshal(cur, &imprint)
	if err != nil || len(imprint.HashedMessage) == 0 {
		return parsedTSTInfo{}, errors.New("malformed TSTInfo messageImprint")
	}
	imprintHash, err := hashFromOID(imprint.HashAlgorithm.Algorithm)
	if err != nil {
		return parsedTSTInfo{}, fmt.Errorf("TSTInfo hash algorithm: %w", err)
	}
	var serial *big.Int
	cur, err = asn1.Unmarshal(cur, &serial)
	if err != nil || serial == nil {
		return parsedTSTInfo{}, errors.New("malformed TSTInfo serialNumber")
	}
	var rawGenTime asn1.RawValue
	cur, err = asn1.Unmarshal(cur, &rawGenTime)
	if err != nil || rawGenTime.Class != asn1.ClassUniversal || rawGenTime.Tag != asn1.TagGeneralizedTime || rawGenTime.IsCompound {
		return parsedTSTInfo{}, errors.New("malformed TSTInfo genTime")
	}
	var genTime time.Time
	if rest, err := asn1.Unmarshal(rawGenTime.FullBytes, &genTime); err != nil || len(rest) != 0 || genTime.IsZero() {
		return parsedTSTInfo{}, errors.New("malformed TSTInfo genTime")
	}

	// Optional fields in strict ASN.1 sequence order:
	// accuracy (SEQUENCE), ordering (BOOLEAN), nonce (INTEGER), tsa ([0]), extensions ([1] IMPLICIT Extensions).
	stage := 0
	for len(cur) > 0 {
		var elem asn1.RawValue
		cur, err = asn1.Unmarshal(cur, &elem)
		if err != nil {
			return parsedTSTInfo{}, errors.New("malformed optional field in TSTInfo")
		}
		switch {
		case elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagSequence && stage < 1:
			stage = 1
		case elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagBoolean && stage < 2:
			stage = 2
		case elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagInteger && stage < 3:
			stage = 3
		case elem.Class == asn1.ClassContextSpecific && elem.Tag == 0 && stage < 4:
			stage = 4
		case elem.Class == asn1.ClassContextSpecific && elem.Tag == 1 && elem.IsCompound && stage < 5:
			stage = 5
			extRest := elem.Bytes
			for len(extRest) > 0 {
				var ext pkix.Extension
				extRest, err = asn1.Unmarshal(extRest, &ext)
				if err != nil {
					return parsedTSTInfo{}, errors.New("malformed TSTInfo extension")
				}
				if ext.Critical {
					return parsedTSTInfo{}, fmt.Errorf("unhandled critical TSTInfo extension %v", ext.Id)
				}
			}
		default:
			return parsedTSTInfo{}, fmt.Errorf("unexpected TSTInfo field class=%d tag=%d at stage %d", elem.Class, elem.Tag, stage)
		}
	}

	return parsedTSTInfo{
		HashAlgorithm: imprintHash,
		HashedMessage: imprint.HashedMessage,
		GenTime:       genTime,
	}, nil
}

func verifyRFC3161Timestamp(tsrBytes, artifact []byte, tsa *timestampAuthority, tr *TrustedRoot) (time.Time, error) {
	if tsa == nil || tsa.Root == nil {
		return time.Time{}, errors.New("timestamp authority has no root certificate")
	}
	var resp rfc3161TimeStampResp
	rest, err := asn1.Unmarshal(tsrBytes, &resp)
	if err != nil || len(rest) != 0 {
		return time.Time{}, errors.New("malformed RFC 3161 TimeStampResp")
	}
	if resp.Status.Status != 0 && resp.Status.Status != 1 {
		return time.Time{}, fmt.Errorf("RFC 3161 TimeStampResp rejected with status %d", resp.Status.Status)
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return time.Time{}, errors.New("RFC 3161 TimeStampResp missing TimeStampToken")
	}

	var fallback []*x509.Certificate
	if tsa.Leaf != nil {
		fallback = []*x509.Certificate{tsa.Leaf}
	}
	signer, tstBytes, embeddedCerts, err := verifyCMS(resp.TimeStampToken.FullBytes, nil, false, oidTSTInfo(), fallback)
	if err != nil {
		return time.Time{}, fmt.Errorf("RFC 3161 TimeStampToken CMS: %w", err)
	}
	if tsa.Leaf != nil && !tsa.Leaf.Equal(signer) {
		return time.Time{}, errors.New("RFC 3161 signer certificate does not match pinned TSA leaf")
	}
	if err := verifyTSALeafEKU(signer); err != nil {
		return time.Time{}, err
	}

	info, err := parseTSTInfo(tstBytes)
	if err != nil {
		return time.Time{}, err
	}
	if tr != nil && tr.isOutOfWindowTSACert(signer, info.GenTime) {
		return time.Time{}, errors.New("RFC 3161 signer certificate belongs to an out-of-window TSA authority")
	}
	wantImprint, err := hashBytes(info.HashAlgorithm, artifact)
	if err != nil {
		return time.Time{}, err
	}
	if subtle.ConstantTimeCompare(wantImprint, info.HashedMessage) != 1 {
		return time.Time{}, errors.New("RFC 3161 message imprint does not match signature")
	}

	roots := tsa.rootCertPool()
	intermediates := x509.NewCertPool()
	for _, ic := range tsa.Intermediates {
		if ic != nil {
			intermediates.AddCert(ic)
		}
	}
	for _, ec := range embeddedCerts {
		if ec == nil || ec.Equal(signer) {
			continue
		}
		if tr != nil && tr.isOutOfWindowTSACert(ec, info.GenTime) {
			continue
		}
		intermediates.AddCert(ec)
	}
	tsaChains, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   info.GenTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("TSA certificate chain at %s: %w", info.GenTime.UTC().Format(time.RFC3339), err)
	}
	if len(tsa.Intermediates) > 0 {
		matchedChain := false
		for _, ch := range tsaChains {
			if chainMatchesPinnedIntermediates(ch, tsa.Intermediates) {
				matchedChain = true
				break
			}
		}
		if !matchedChain {
			return time.Time{}, errors.New("TSA certificate chain did not traverse authority's pinned intermediate CA")
		}
	}
	if !tsa.ValidityPeriodStart.IsZero() && info.GenTime.Before(tsa.ValidityPeriodStart) {
		return time.Time{}, errors.New("timestamp is before TSA validity period start")
	}
	if !tsa.ValidityPeriodEnd.IsZero() && info.GenTime.After(tsa.ValidityPeriodEnd) {
		return time.Time{}, errors.New("timestamp is after TSA validity period end")
	}
	return info.GenTime, nil
}

// verifyTSALeafEKU enforces RFC 3161 §2.3: a TSA signing certificate must
// carry a critical ExtendedKeyUsage extension whose sole purpose is
// id-kp-timeStamping.
func verifyTSALeafEKU(leaf *x509.Certificate) error {
	if leaf == nil {
		return errors.New("nil TSA signer certificate")
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(leaf.UnknownExtKeyUsage) != 0 {
		return errors.New("TSA certificate must contain id-kp-timeStamping as its sole extended key usage")
	}
	criticalEKU := false
	ekuCount := 0
	oidEKU := oidExtKeyUsage()
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidEKU) {
			ekuCount++
			criticalEKU = ext.Critical
		}
	}
	if ekuCount != 1 || !criticalEKU {
		return errors.New("TSA certificate must mark ExtendedKeyUsage critical")
	}
	return nil
}
