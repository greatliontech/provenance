package provenance

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"
)

func oidExtensionCTSCT() asn1.ObjectIdentifier    { return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2} }
func oidExtensionCTPoison() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3} }
func oidExtKeyUsage() asn1.ObjectIdentifier       { return asn1.ObjectIdentifier{2, 5, 29, 37} }
func oidCTPrecertSigning() asn1.ObjectIdentifier  { return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4} }

type parsedSCT struct {
	Version    uint8
	LogID      [32]byte
	Timestamp  uint64
	Extensions []byte
	HashAlg    uint8
	SigAlg     uint8
	Signature  []byte
}

func parseSCTsFromCertificate(leaf *x509.Certificate) ([]parsedSCT, error) {
	if leaf == nil {
		return nil, errors.New("nil leaf certificate")
	}
	var extVal []byte
	found := false
	oidSCT := oidExtensionCTSCT()
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidSCT) {
			if found {
				return nil, errors.New("duplicate SCT list extensions in certificate")
			}
			found = true
			extVal = ext.Value
		}
	}
	if !found {
		return nil, errors.New("certificate contains no embedded SCT list extension")
	}
	var listBytes []byte
	rest, err := asn1.Unmarshal(extVal, &listBytes)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("malformed ASN.1 OCTET STRING in SCT list extension")
	}
	return parseTLSSerializedSCTList(listBytes)
}

func parseTLSSerializedSCTList(b []byte) ([]parsedSCT, error) {
	if len(b) < 2 {
		return nil, errors.New("truncated SCT list")
	}
	listLen := int(binary.BigEndian.Uint16(b[:2]))
	if listLen == 0 || 2+listLen != len(b) {
		return nil, errors.New("invalid SCT list length")
	}
	cur := b[2:]
	var out []parsedSCT
	for len(cur) > 0 {
		if len(cur) < 2 {
			return nil, errors.New("truncated SCT entry length")
		}
		sctLen := int(binary.BigEndian.Uint16(cur[:2]))
		if sctLen == 0 || 2+sctLen > len(cur) {
			return nil, errors.New("invalid SCT entry length")
		}
		sct, err := parseOneSCT(cur[2 : 2+sctLen])
		if err != nil {
			return nil, err
		}
		out = append(out, sct)
		cur = cur[2+sctLen:]
	}
	if len(out) == 0 {
		return nil, errors.New("empty SCT list")
	}
	return out, nil
}

func parseOneSCT(b []byte) (parsedSCT, error) {
	// version(1) + log_id(32) + timestamp(8) + ext_len(2) + hash_alg(1) + sig_alg(1) + sig_len(2) = 47 minimum.
	if len(b) < 47 {
		return parsedSCT{}, errors.New("truncated SCT")
	}
	var sct parsedSCT
	sct.Version = b[0]
	copy(sct.LogID[:], b[1:33])
	sct.Timestamp = binary.BigEndian.Uint64(b[33:41])
	extLen := int(binary.BigEndian.Uint16(b[41:43]))
	if 43+extLen+4 > len(b) {
		return parsedSCT{}, errors.New("truncated SCT extensions or signature")
	}
	sct.Extensions = append([]byte(nil), b[43:43+extLen]...)
	off := 43 + extLen
	sct.HashAlg = b[off]
	sct.SigAlg = b[off+1]
	sigLen := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
	if off+4+sigLen != len(b) {
		return parsedSCT{}, errors.New("invalid SCT signature length")
	}
	sct.Signature = append([]byte(nil), b[off+4:]...)
	return sct, nil
}

// buildPrecertTBS strips the embedded SCT list extension (1.3.6.1.4.1.11129.2.4.2)
// from rawTBS and optionally replaces the issuer Name when a RFC 6962
// precertificate signing intermediate issued the leaf.
func buildPrecertTBS(rawTBS, overrideIssuerRaw []byte) ([]byte, error) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(rawTBS, &outer)
	if err != nil || len(rest) != 0 || outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return nil, errors.New("malformed TBSCertificate sequence")
	}
	var fields []asn1.RawValue
	cur := outer.Bytes
	for len(cur) > 0 {
		var elem asn1.RawValue
		cur, err = asn1.Unmarshal(cur, &elem)
		if err != nil {
			return nil, errors.New("malformed TBSCertificate field")
		}
		fields = append(fields, elem)
	}
	// Determine issuer field index: 3 when [0] EXPLICIT version is present, else 2.
	issuerIdx := 2
	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == 0 {
		issuerIdx = 3
	}
	if len(fields) <= issuerIdx {
		return nil, errors.New("truncated TBSCertificate fields")
	}

	var rebuilt []byte
	removedSCT := false
	for i, f := range fields {
		if i == issuerIdx && len(overrideIssuerRaw) > 0 {
			rebuilt = append(rebuilt, overrideIssuerRaw...)
			continue
		}
		if f.Class == asn1.ClassContextSpecific && f.Tag == 3 && f.IsCompound {
			var extSeq asn1.RawValue
			r, err := asn1.Unmarshal(f.Bytes, &extSeq)
			if err != nil || len(r) != 0 || extSeq.Class != asn1.ClassUniversal || extSeq.Tag != asn1.TagSequence || !extSeq.IsCompound {
				return nil, errors.New("malformed TBSCertificate extensions sequence")
			}
			var keptExts []byte
			extCur := extSeq.Bytes
			oidSCT := oidExtensionCTSCT()
			for len(extCur) > 0 {
				var extRaw asn1.RawValue
				extCur, err = asn1.Unmarshal(extCur, &extRaw)
				if err != nil || extRaw.Class != asn1.ClassUniversal || extRaw.Tag != asn1.TagSequence || !extRaw.IsCompound {
					return nil, errors.New("malformed X.509 extension")
				}
				var extOID asn1.ObjectIdentifier
				if _, err := asn1.Unmarshal(extRaw.Bytes, &extOID); err != nil {
					return nil, errors.New("malformed X.509 extension OID")
				}
				if extOID.Equal(oidSCT) {
					removedSCT = true
					continue
				}
				keptExts = append(keptExts, extRaw.FullBytes...)
			}
			if len(keptExts) > 0 {
				innerSeq, err := asn1.Marshal(asn1.RawValue{
					Class:      asn1.ClassUniversal,
					Tag:        asn1.TagSequence,
					IsCompound: true,
					Bytes:      keptExts,
				})
				if err != nil {
					return nil, err
				}
				wrappedExts, err := asn1.Marshal(asn1.RawValue{
					Class:      asn1.ClassContextSpecific,
					Tag:        3,
					IsCompound: true,
					Bytes:      innerSeq,
				})
				if err != nil {
					return nil, err
				}
				rebuilt = append(rebuilt, wrappedExts...)
			}
			continue
		}
		rebuilt = append(rebuilt, f.FullBytes...)
	}
	if !removedSCT {
		return nil, errors.New("SCT list extension not found in TBSCertificate")
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      rebuilt,
	})
}

func isCTPrecertSigningCert(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	oidPrecert := oidCTPrecertSigning()
	for _, u := range c.UnknownExtKeyUsage {
		if u.Equal(oidPrecert) {
			return true
		}
	}
	oidEKU := oidExtKeyUsage()
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidEKU) {
			continue
		}
		var oids []asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(ext.Value, &oids); err == nil && len(rest) == 0 {
			for _, oid := range oids {
				if oid.Equal(oidPrecert) {
					return true
				}
			}
		}
	}
	return false
}

func serializeSCTSignatureInput(sct parsedSCT, issuerSPKI, precertTBS []byte) ([]byte, error) {
	if len(precertTBS) == 0 || len(precertTBS) > 0xffffff {
		return nil, fmt.Errorf("invalid precertificate TBSCertificate length %d", len(precertTBS))
	}
	if len(sct.Extensions) > 0xffff {
		return nil, fmt.Errorf("invalid SCT extensions length %d", len(sct.Extensions))
	}
	issuerKeyHash := sha256.Sum256(issuerSPKI)
	out := make([]byte, 0, 1+1+8+2+32+3+len(precertTBS)+2+len(sct.Extensions))
	out = append(out, sct.Version) // sct_version = v1 (0)
	out = append(out, 0)           // signature_type = certificate_timestamp (0)
	out = binary.BigEndian.AppendUint64(out, sct.Timestamp)
	out = binary.BigEndian.AppendUint16(out, 1) // entry_type = precert_entry (1)
	out = append(out, issuerKeyHash[:]...)
	tbsLen := len(precertTBS)
	out = append(out, byte(tbsLen>>16), byte(tbsLen>>8), byte(tbsLen))
	out = append(out, precertTBS...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(sct.Extensions)))
	out = append(out, sct.Extensions...)
	return out, nil
}

func verifySCTSignature(pub crypto.PublicKey, sct parsedSCT, signedInput []byte) error {
	// TLS 1.3 intrinsic Ed25519 (0x0807).
	if sct.HashAlg == 8 && sct.SigAlg == 7 {
		edKey, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("CT log public key is not Ed25519")
		}
		return verifyPublicKeySignature(edKey, signedInput, sct.Signature, 0, false)
	}
	var h crypto.Hash
	switch sct.HashAlg {
	case 4:
		h = crypto.SHA256
	case 5:
		h = crypto.SHA384
	case 6:
		h = crypto.SHA512
	default:
		return fmt.Errorf("unsupported SCT hash algorithm %d", sct.HashAlg)
	}
	switch sct.SigAlg {
	case 3: // ECDSA
		if _, ok := pub.(*ecdsa.PublicKey); !ok {
			return errors.New("CT log public key is not ECDSA")
		}
	case 1: // RSA
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return errors.New("CT log public key is not RSA")
		}
	default:
		return fmt.Errorf("unsupported SCT signature algorithm %d", sct.SigAlg)
	}
	return verifyPublicKeySignature(pub, signedInput, sct.Signature, h, false)
}

// verifyEmbeddedSCTs verifies that at least threshold distinct CT logs in tr
// signed a valid RFC 6962 v1 embedded SCT over leaf within each CT log's
// validity window.
func verifyEmbeddedSCTs(chains [][]*x509.Certificate, threshold int, tr *TrustedRoot) error {
	if len(chains) == 0 || len(chains[0]) == 0 || chains[0][0] == nil {
		return errors.New("no verified certificate chains")
	}
	leaf := chains[0][0]
	scts, err := parseSCTsFromCertificate(leaf)
	if err != nil {
		return err
	}
	verifiedLogs := make(map[string]bool)
	for _, sct := range scts {
		if sct.Version != 0 {
			continue
		}
		keyIDHex := hex.EncodeToString(sct.LogID[:])
		if verifiedLogs[keyIDHex] {
			continue
		}
		ctLog, ok := tr.ctLogs[keyIDHex]
		if !ok {
			continue
		}
		if sct.Timestamp > math.MaxInt64 {
			continue
		}
		sctTime := time.UnixMilli(int64(sct.Timestamp))
		if !ctLog.ValidityPeriodStart.IsZero() && sctTime.Before(ctLog.ValidityPeriodStart) {
			continue
		}
		if !ctLog.ValidityPeriodEnd.IsZero() && sctTime.After(ctLog.ValidityPeriodEnd) {
			continue
		}
		for _, chain := range chains {
			if len(chain) < 2 {
				continue
			}
			issuer := chain[1]
			var overrideIssuer []byte
			if isCTPrecertSigningCert(issuer) {
				if len(chain) < 3 {
					continue
				}
				issuer = chain[2]
				overrideIssuer = issuer.RawSubject
			}
			precertTBS, err := buildPrecertTBS(leaf.RawTBSCertificate, overrideIssuer)
			if err != nil {
				continue
			}
			input, err := serializeSCTSignatureInput(sct, issuer.RawSubjectPublicKeyInfo, precertTBS)
			if err != nil {
				continue
			}
			if verifySCTSignature(ctLog.PublicKey, sct, input) == nil {
				verifiedLogs[keyIDHex] = true
				break
			}
		}
	}
	if len(verifiedLogs) < threshold {
		return fmt.Errorf("verified %d SCT entries, need at least %d", len(verifiedLogs), threshold)
	}
	return nil
}
