package provenance

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

type virtualCA struct {
	rootCert     *x509.Certificate
	intermediate *x509.Certificate
	interKey     *ecdsa.PrivateKey
	ctKey        *ecdsa.PrivateKey
	rekorKey     *ecdsa.PrivateKey
}

func newVirtualCA(t *testing.T) *virtualCA {
	t.Helper()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "virtual-fulcio-root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "virtual-fulcio-intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}

	ctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rekorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &virtualCA{
		rootCert:     rootCert,
		intermediate: interCert,
		interKey:     interKey,
		ctKey:        ctKey,
		rekorKey:     rekorKey,
	}
}

func (v *virtualCA) trustedRootBytes(t *testing.T) []byte {
	t.Helper()
	now := time.Now()
	ctSPKI, err := x509.MarshalPKIXPublicKey(&v.ctKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ctID := sha256.Sum256(ctSPKI)
	rekorSPKI, err := x509.MarshalPKIXPublicKey(&v.rekorKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rekorID := sha256.Sum256(rekorSPKI)

	doc := map[string]any{
		"mediaType": trustedRootMediaType01,
		"tlogs": []map[string]any{{
			"baseUrl":       "https://rekor.virtual.invalid",
			"hashAlgorithm": "SHA2_256",
			"logId":         map[string]any{"keyId": base64.StdEncoding.EncodeToString(rekorID[:])},
			"publicKey": map[string]any{
				"rawBytes":   base64.StdEncoding.EncodeToString(rekorSPKI),
				"keyDetails": "PKIX_ECDSA_P256_SHA_256",
				"validFor":   map[string]any{"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
			},
		}},
		"certificateAuthorities": []map[string]any{{
			"uri": "https://fulcio.virtual.invalid",
			"certChain": map[string]any{
				"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(v.intermediate.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(v.rootCert.Raw)},
				},
			},
			"validFor": map[string]any{
				"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
				"end":   now.Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
			},
		}},
		"ctlogs": []map[string]any{{
			"baseUrl":       "https://ct.virtual.invalid",
			"hashAlgorithm": "SHA2_256",
			"logId":         map[string]any{"keyId": base64.StdEncoding.EncodeToString(ctID[:])},
			"publicKey": map[string]any{
				"rawBytes":   base64.StdEncoding.EncodeToString(ctSPKI),
				"keyDetails": "PKIX_ECDSA_P256_SHA_256",
				"validFor":   map[string]any{"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
			},
		}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (v *virtualCA) generateLeafCert(t *testing.T, subject, issuer string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	issDER, err := asn1.MarshalWithParams(issuer, "utf8")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(10 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: []pkix.Extension{
			{Id: oidFulcioIssuerV1(), Value: []byte(issuer)},
			{Id: oidFulcioIssuerV2(), Value: issDER},
		},
	}
	if strings.Contains(subject, "://") {
		u, err := url.Parse(subject)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = []*url.URL{u}
	} else {
		tmpl.EmailAddresses = []string{subject}
	}

	baseDER, err := x509.CreateCertificate(rand.Reader, tmpl, v.intermediate, &key.PublicKey, v.interKey)
	if err != nil {
		t.Fatal(err)
	}
	base, err := x509.ParseCertificate(baseDER)
	if err != nil {
		t.Fatal(err)
	}

	ctSPKI, err := x509.MarshalPKIXPublicKey(&v.ctKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ctID := sha256.Sum256(ctSPKI)
	tsMillis := uint64(time.Now().UnixMilli())
	sct := parsedSCT{
		Version:   0,
		LogID:     ctID,
		Timestamp: tsMillis,
		HashAlg:   4,
		SigAlg:    3,
	}
	input, err := serializeSCTSignatureInput(sct, v.intermediate.RawSubjectPublicKeyInfo, base.RawTBSCertificate)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(input)
	sctSig, err := ecdsa.SignASN1(rand.Reader, v.ctKey, h[:])
	if err != nil {
		t.Fatal(err)
	}

	var rawSCT []byte
	rawSCT = append(rawSCT, 0)
	rawSCT = append(rawSCT, ctID[:]...)
	rawSCT = binary.BigEndian.AppendUint64(rawSCT, tsMillis)
	rawSCT = binary.BigEndian.AppendUint16(rawSCT, 0)
	rawSCT = append(rawSCT, 4, 3)
	rawSCT = binary.BigEndian.AppendUint16(rawSCT, uint16(len(sctSig)))
	rawSCT = append(rawSCT, sctSig...)

	var list []byte
	list = binary.BigEndian.AppendUint16(list, uint16(2+len(rawSCT)))
	list = binary.BigEndian.AppendUint16(list, uint16(len(rawSCT)))
	list = append(list, rawSCT...)
	asnList, err := asn1.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: oidExtensionCTSCT(), Value: asnList})
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, v.intermediate, &key.PublicKey, v.interKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, key
}

func signDetachedCMSDER(t *testing.T, payload []byte, chain []*x509.Certificate, signer crypto.Signer, unsignedAttrs []cmsAttribute) []byte {
	t.Helper()
	leaf := chain[0]
	digest := sha256.Sum256(payload)
	ctVal, err := asn1.Marshal(oidData())
	if err != nil {
		t.Fatal(err)
	}
	mdVal, err := asn1.Marshal(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	a1, err := asn1.Marshal(cmsAttribute{
		Type:   oidAttrContentType(),
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctVal},
	})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := asn1.Marshal(cmsAttribute{
		Type:   oidAttrMsgDigest(),
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdVal},
	})
	if err != nil {
		t.Fatal(err)
	}
	elems := [][]byte{a1, a2}
	slices.SortFunc(elems, bytes.Compare)
	var attrsBytes []byte
	for _, e := range elems {
		attrsBytes = append(attrsBytes, e...)
	}
	setDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      attrsBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	saHash := sha256.Sum256(setDER)
	sigBytes, err := signer.Sign(rand.Reader, saHash[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	sidDER, err := asn1.Marshal(cmsIssuerAndSerial{
		Issuer:       asn1.RawValue{FullBytes: leaf.RawIssuer},
		SerialNumber: leaf.SerialNumber,
	})
	if err != nil {
		t.Fatal(err)
	}
	sha256Alg := pkix.AlgorithmIdentifier{
		Algorithm:  oidDigestSHA256(),
		Parameters: asn1.NullRawValue,
	}
	si := cmsSignerInfo{
		Version:         1,
		SID:             asn1.RawValue{FullBytes: sidDER},
		DigestAlgorithm: sha256Alg,
		SignedAttrs: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      attrsBytes,
		},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256()},
		Signature:          sigBytes,
		UnsignedAttrs:      unsignedAttrs,
	}
	return encodeSignedDataDER(t, &cmsSignedData{
		Version: 1,
		DigestAlgorithms: asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSet,
			IsCompound: true,
			Bytes:      mustMarshalASN1(t, sha256Alg),
		},
		EncapContentInfo: cmsEncapsulatedContentInfo{EContentType: oidData()},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      concatCertsDER(chain),
		},
		SignerInfos: []cmsSignerInfo{si},
	})
}

func encodeSignedDataDER(t *testing.T, sd *cmsSignedData) []byte {
	t.Helper()
	sdDER := mustMarshalASN1(t, *sd)
	return mustMarshalASN1(t, cmsContentInfo{
		ContentType: oidSignedData(),
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	})
}

func mustMarshalASN1(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func concatCertsDER(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		if c != nil {
			out = append(out, c.Raw...)
		}
	}
	return out
}

func makeCMSAttribute(t *testing.T, oid asn1.ObjectIdentifier, val any) cmsAttribute {
	t.Helper()
	vDER, err := asn1.Marshal(val)
	if err != nil {
		t.Fatal(err)
	}
	return cmsAttribute{
		Type:   oid,
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: vDER},
	}
}

func joinCommitRaw(payload, gpgsig, gpgsigSha256 []byte) []byte {
	var hdr bytes.Buffer
	writeHdr := func(name string, sig []byte) {
		if len(sig) == 0 {
			return
		}
		for i, line := range bytes.SplitAfter(sig, []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			if i == 0 {
				hdr.WriteString(name)
			}
			hdr.WriteByte(' ')
			hdr.Write(line)
			if line[len(line)-1] != '\n' {
				hdr.WriteByte('\n')
			}
		}
	}
	writeHdr("gpgsig", gpgsig)
	writeHdr("gpgsig-sha256", gpgsigSha256)
	insertAt := len(payload)
	if sep := bytes.Index(payload, []byte("\n\n")); sep >= 0 {
		insertAt = sep + 1
	} else if len(payload) > 0 && payload[0] == '\n' {
		insertAt = 0
	}
	out := make([]byte, 0, len(payload)+hdr.Len())
	out = append(out, payload[:insertAt]...)
	out = append(out, hdr.Bytes()...)
	out = append(out, payload[insertAt:]...)
	return out
}

func joinTagRaw(payload, gpgsig, gpgsigSha256, inBody []byte) []byte {
	withHeaders := joinCommitRaw(payload, gpgsig, gpgsigSha256)
	return append(withHeaders, inBody...)
}

func marshalOtherNameSANExt(t *testing.T, name string, critical bool) pkix.Extension {
	t.Helper()
	onBytes, err := asn1.MarshalWithParams(fulcioOtherName{
		ID:    oidFulcioOtherName(),
		Value: name,
	}, "tag:0")
	if err != nil {
		t.Fatal(err)
	}
	sans, err := asn1.Marshal([]asn1.RawValue{{FullBytes: onBytes}})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{
		Id:       oidSubjectAltName(),
		Critical: critical,
		Value:    sans,
	}
}
