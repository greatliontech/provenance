package provenance

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
)

func TestCrossAuthorityIntermediateWindowEnforcement(t *testing.T) {
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "shared-fulcio-root"},
		NotBefore:             now.Add(-24 * time.Hour),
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

	makeIntermediate := func(serial int64, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, &k.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}

	retiredInter, retiredKey := makeIntermediate(101, "retired-intermediate")
	activeInter, activeKey := makeIntermediate(102, "active-intermediate")

	issueLeaf := func(issuerCert *x509.Certificate, issuerKey *ecdsa.PrivateKey) *x509.Certificate {
		lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(200),
			NotBefore:      now.Add(-time.Minute),
			NotAfter:       now.Add(10 * time.Minute),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			EmailAddresses: []string{"signer@example.com"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, &lk.PublicKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	retiredLeaf := issueLeaf(retiredInter, retiredKey)
	activeLeaf := issueLeaf(activeInter, activeKey)
	directRootLeaf := issueLeaf(rootCert, rootKey)

	// Entry 1: [retiredInter, rootCert] expired 2 hours ago.
	// Entry 2: [activeInter, rootCert] active now.
	doc := map[string]any{
		"mediaType": trustedRootMediaType01,
		"certificateAuthorities": []map[string]any{
			{
				"uri": "https://fulcio.retired.invalid",
				"certChain": map[string]any{
					"certificates": []map[string]any{
						{"rawBytes": base64.StdEncoding.EncodeToString(retiredInter.Raw)},
						{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
					},
				},
				"validFor": map[string]any{
					"start": now.Add(-12 * time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
			{
				"uri": "https://fulcio.active.invalid",
				"certChain": map[string]any{
					"certificates": []map[string]any{
						{"rawBytes": base64.StdEncoding.EncodeToString(activeInter.Raw)},
						{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
					},
				},
				"validFor": map[string]any{
					"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(12 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ParseTrustedRoot(raw)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := tr.verifyFulcioAt(activeLeaf, nil, now); err != nil {
		t.Fatalf("active intermediate leaf failed: %v", err)
	}
	if _, err := tr.verifyFulcioAt(retiredLeaf, []*x509.Certificate{retiredInter}, now); err == nil {
		t.Fatal("retired intermediate smuggled via extra certificates verified under active sibling authority")
	}
	if _, err := tr.verifyFulcioAt(directRootLeaf, nil, now); err == nil {
		t.Fatal("leaf signed directly by root bypassed authority's pinned intermediate CA")
	}

	// Also verify a root-only active entry rejects an explicitly retired intermediate from extra.
	rootOnlyDoc := map[string]any{
		"mediaType": trustedRootMediaType01,
		"certificateAuthorities": []map[string]any{
			{
				"uri": "https://fulcio.retired.invalid",
				"certChain": map[string]any{
					"certificates": []map[string]any{
						{"rawBytes": base64.StdEncoding.EncodeToString(retiredInter.Raw)},
						{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
					},
				},
				"validFor": map[string]any{
					"start": now.Add(-12 * time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
			{
				"uri": "https://fulcio.rootonly.invalid",
				"certChain": map[string]any{
					"certificates": []map[string]any{
						{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
					},
				},
				"validFor": map[string]any{
					"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(12 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
		},
	}
	rootOnlyRaw, err := json.Marshal(rootOnlyDoc)
	if err != nil {
		t.Fatal(err)
	}
	rootOnlyTR, err := ParseTrustedRoot(rootOnlyRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootOnlyTR.verifyFulcioAt(retiredLeaf, []*x509.Certificate{retiredInter}, now); err == nil {
		t.Fatal("retired intermediate smuggled via extra into root-only authority verified")
	}

	// Certificate-only git verification (requireTransparency == false / verifyFulcioChain)
	// also enforces topological intermediate pinning: a leaf signed directly by rootCert or
	// via an unpinned intermediate is rejected when the trusted root pins [activeInter, rootCert].
	activeOnlyDoc := map[string]any{
		"mediaType": trustedRootMediaType01,
		"certificateAuthorities": []map[string]any{{
			"uri": "https://fulcio.active.invalid",
			"certChain": map[string]any{
				"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(activeInter.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
				},
			},
			"validFor": map[string]any{
				"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
				"end":   now.Add(12 * time.Hour).UTC().Format(time.RFC3339Nano),
			},
		}},
	}
	activeOnlyRaw, err := json.Marshal(activeOnlyDoc)
	if err != nil {
		t.Fatal(err)
	}
	activeOnlyTR, err := ParseTrustedRoot(activeOnlyRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := activeOnlyTR.verifyFulcioChain(activeLeaf, nil); err != nil {
		t.Fatalf("verifyFulcioChain(activeLeaf) = %v, want nil", err)
	}
	if err := activeOnlyTR.verifyFulcioChain(directRootLeaf, nil); err == nil || !strings.Contains(err.Error(), "pinned intermediate") {
		t.Fatalf("verifyFulcioChain(directRootLeaf) = %v, want pinned-intermediate rejection", err)
	}
	if err := activeOnlyTR.verifyFulcioChain(retiredLeaf, []*x509.Certificate{retiredInter}); err == nil || !strings.Contains(err.Error(), "pinned intermediate") {
		t.Fatalf("verifyFulcioChain(unpinned intermediate) = %v, want pinned-intermediate rejection", err)
	}

	// Verify TSA intermediate pinning and cross-entry TSA window enforcement.
	tsaLeafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tsaEKUVal := mustMarshalASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	tsaLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(300),
		Subject:      pkix.Name{CommonName: "retired-tsa-leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{
			Id:       oidExtKeyUsage(),
			Critical: true,
			Value:    tsaEKUVal,
		}},
	}
	tsaLeafDER, err := x509.CreateCertificate(rand.Reader, tsaLeafTmpl, retiredInter, &tsaLeafKey.PublicKey, retiredKey)
	if err != nil {
		t.Fatal(err)
	}
	tsaLeafCert, _ := x509.ParseCertificate(tsaLeafDER)
	// 1. Token carries both tsaLeafCert and retiredInter, judged against TSA pinning [activeInter, rootCert].
	tsr := buildTestRFC3161TokenWithChain(t, []byte("artifact"), now, 0, []*x509.Certificate{tsaLeafCert, retiredInter}, tsaLeafKey)
	tsaPinned := &timestampAuthority{
		Root:          rootCert,
		Intermediates: []*x509.Certificate{activeInter},
	}
	if _, err := verifyRFC3161Timestamp(tsr, []byte("artifact"), tsaPinned, nil); err == nil || !strings.Contains(err.Error(), "pinned intermediate") {
		t.Fatalf("verifyRFC3161Timestamp(sibling intermediate) = %v, want pinned-intermediate failure", err)
	}

	// 2. Retired TSA intermediate smuggled via TimeStampToken.Certificates into a root-only active TSA entry.
	tsaSmuggleDoc := map[string]any{
		"mediaType": trustedRootMediaType01,
		"timestampAuthorities": []map[string]any{
			{
				"uri": "https://tsa.retired-inter.invalid",
				"certChain": map[string]any{"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(retiredInter.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
				}},
				"validFor": map[string]any{
					"start": now.Add(-12 * time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
			{
				"uri": "https://tsa.rootonly.invalid",
				"certChain": map[string]any{"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
				}},
				"validFor": map[string]any{
					"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(12 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
		},
	}
	tsaSmuggleRaw, _ := json.Marshal(tsaSmuggleDoc)
	tsaSmuggleTR, err := ParseTrustedRoot(tsaSmuggleRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyTimestamps(context.Background(), [][]byte{tsr}, []byte("artifact"), tsaSmuggleTR); err == nil {
		t.Fatal("retired TSA intermediate smuggled via token certificates into root-only TSA verified")
	}

	// 3. Retired TSA signing leaf under active intermediate/root TSA entry.
	activeTSALeafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	activeTSALeafDER, err := x509.CreateCertificate(rand.Reader, tsaLeafTmpl, activeInter, &activeTSALeafKey.PublicKey, activeKey)
	if err != nil {
		t.Fatal(err)
	}
	retiredLeafUnderActiveInter, _ := x509.ParseCertificate(activeTSALeafDER)
	tsrRetiredLeaf := buildTestRFC3161TokenWithChain(t, []byte("artifact"), now, 0, []*x509.Certificate{retiredLeafUnderActiveInter}, activeTSALeafKey)
	tsaLeafRotateDoc := map[string]any{
		"mediaType": trustedRootMediaType01,
		"timestampAuthorities": []map[string]any{
			{
				"uri": "https://tsa.retired-leaf.invalid",
				"certChain": map[string]any{"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(retiredLeafUnderActiveInter.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(activeInter.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
				}},
				"validFor": map[string]any{
					"start": now.Add(-12 * time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
			{
				"uri": "https://tsa.active-inter.invalid",
				"certChain": map[string]any{"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(activeInter.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(rootCert.Raw)},
				}},
				"validFor": map[string]any{
					"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(12 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
		},
	}
	tsaLeafRotateRaw, _ := json.Marshal(tsaLeafRotateDoc)
	tsaLeafRotateTR, err := ParseTrustedRoot(tsaLeafRotateRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyTimestamps(context.Background(), [][]byte{tsrRetiredLeaf}, []byte("artifact"), tsaLeafRotateTR); err == nil {
		t.Fatal("retired TSA leaf verified via broader active sibling TSA intermediate entry")
	}
}

func TestVerifyCriticalOtherNameSANAndPoisonRejection(t *testing.T) {
	ctx := context.Background()
	vs := newVirtualCA(t)
	tr, err := ParseTrustedRoot(vs.trustedRootBytes(t))
	if err != nil {
		t.Fatal(err)
	}

	const workflowIdentity = "https://github.com/example/repo/.github/workflows/ci.yaml@refs/heads/main"
	const ghIssuer = "https://token.actions.githubusercontent.com"

	makeCustomLeaf := func(extraExts ...pkix.Extension) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		issDER, err := asn1.MarshalWithParams(ghIssuer, "utf8")
		if err != nil {
			t.Fatal(err)
		}
		exts := []pkix.Extension{
			{Id: oidFulcioIssuerV2(), Value: issDER},
		}
		exts = append(exts, extraExts...)
		tmpl := &x509.Certificate{
			SerialNumber:    big.NewInt(777),
			NotBefore:       time.Now().Add(-time.Minute),
			NotAfter:        time.Now().Add(10 * time.Minute),
			KeyUsage:        x509.KeyUsageDigitalSignature,
			ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			ExtraExtensions: exts,
		}
		baseDER, err := x509.CreateCertificate(rand.Reader, tmpl, vs.intermediate, &key.PublicKey, vs.interKey)
		if err != nil {
			t.Fatal(err)
		}
		base, err := x509.ParseCertificate(baseDER)
		if err != nil {
			t.Fatal(err)
		}
		ctSPKI, err := x509.MarshalPKIXPublicKey(&vs.ctKey.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		ctID := sha256.Sum256(ctSPKI)
		tsMillis := uint64(time.Now().UnixMilli())
		sct := parsedSCT{Version: 0, LogID: ctID, Timestamp: tsMillis, HashAlg: 4, SigAlg: 3}
		input, err := serializeSCTSignatureInput(sct, vs.intermediate.RawSubjectPublicKeyInfo, base.RawTBSCertificate)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(input)
		sctSig, err := ecdsa.SignASN1(rand.Reader, vs.ctKey, h[:])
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
		leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, vs.intermediate, &key.PublicKey, vs.interKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(leafDER)
		if err != nil {
			t.Fatal(err)
		}
		return leaf, key
	}

	t.Run("critical Fulcio OtherName-only SAN verifies end-to-end", func(t *testing.T) {
		leaf, key := makeCustomLeaf(marshalOtherNameSANExt(t, workflowIdentity, true))
		payload := minimalCommitPayload()
		sig := detachedCMS(t, payload, []*x509.Certificate{leaf}, key)
		obj := Object{Kind: Commit, Format: SHA1, Raw: joinCommitRaw(payload, sig, nil)}
		vi, err := Verify(ctx, obj, Identity{Issuer: ghIssuer, Subject: workflowIdentity}, tr, false)
		if err != nil {
			t.Fatalf("Verify(critical OtherName leaf) = %v, want nil", err)
		}
		if vi.Subject != workflowIdentity || vi.Issuer != ghIssuer {
			t.Fatalf("identity = (%q, %q), want (%q, %q)", vi.Subject, vi.Issuer, workflowIdentity, ghIssuer)
		}
		if err := judgeLeafAt(leaf, nil, time.Now(), tr); err != nil {
			t.Fatalf("judgeLeafAt(critical OtherName leaf) = %v, want nil", err)
		}
	})

	t.Run("CT precertificate poison extension is rejected", func(t *testing.T) {
		leaf, key := makeCustomLeaf(
			marshalOtherNameSANExt(t, workflowIdentity, true),
			pkix.Extension{Id: oidExtensionCTPoison(), Critical: false, Value: []byte{0x05, 0x00}},
		)
		payload := minimalCommitPayload()
		sig := detachedCMS(t, payload, []*x509.Certificate{leaf}, key)
		obj := Object{Kind: Commit, Format: SHA1, Raw: joinCommitRaw(payload, sig, nil)}
		if _, err := Verify(ctx, obj, Identity{Issuer: ghIssuer, Subject: workflowIdentity}, tr, false); err == nil || !strings.Contains(err.Error(), "poison") {
			t.Fatalf("Verify(poisoned leaf) = %v, want poison rejection", err)
		}
		if err := judgeLeafAt(leaf, nil, time.Now(), tr); err == nil || !strings.Contains(err.Error(), "poison") {
			t.Fatalf("judgeLeafAt(poisoned leaf) = %v, want poison rejection", err)
		}
	})

	t.Run("unsupported critical GeneralName tag is rejected", func(t *testing.T) {
		dirName, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: []byte{0x30, 0x00}}})
		if err != nil {
			t.Fatal(err)
		}
		leaf, key := makeCustomLeaf(pkix.Extension{Id: oidSubjectAltName(), Critical: true, Value: dirName})
		payload := minimalCommitPayload()
		sig := detachedCMS(t, payload, []*x509.Certificate{leaf}, key)
		obj := Object{Kind: Commit, Format: SHA1, Raw: joinCommitRaw(payload, sig, nil)}
		if _, err := Verify(ctx, obj, Identity{Issuer: ghIssuer, Subject: workflowIdentity}, tr, false); err == nil {
			t.Fatal("Verify(unsupported critical GeneralName) = nil, want error")
		}
	})

	t.Run("SCT timestamp overflowing int64 fails closed without wraparound", func(t *testing.T) {
		leaf, _ := vs.generateLeafCert(t, testSubject, testIssuer)
		chains, err := tr.verifyFulcioAt(leaf, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		// Build a synthetic leaf whose SCT timestamp exceeds math.MaxInt64.
		var badSCT []byte
		ctSPKI, _ := x509.MarshalPKIXPublicKey(&vs.ctKey.PublicKey)
		ctID := sha256.Sum256(ctSPKI)
		badSCT = append(badSCT, 0)
		badSCT = append(badSCT, ctID[:]...)
		badSCT = binary.BigEndian.AppendUint64(badSCT, uint64(math.MaxInt64)+1000)
		badSCT = binary.BigEndian.AppendUint16(badSCT, 0)
		badSCT = append(badSCT, 4, 3)
		badSCT = binary.BigEndian.AppendUint16(badSCT, 2)
		badSCT = append(badSCT, 0x30, 0x00)
		var list []byte
		list = binary.BigEndian.AppendUint16(list, uint16(2+len(badSCT)))
		list = binary.BigEndian.AppendUint16(list, uint16(len(badSCT)))
		list = append(list, badSCT...)
		asnList, _ := asn1.Marshal(list)

		cloned := *leaf
		var exts []pkix.Extension
		for _, e := range leaf.Extensions {
			if !e.Id.Equal(oidExtensionCTSCT()) {
				exts = append(exts, e)
			}
		}
		exts = append(exts, pkix.Extension{Id: oidExtensionCTSCT(), Value: asnList})
		cloned.Extensions = exts
		chains[0][0] = &cloned
		if err := verifyEmbeddedSCTs(chains, 1, tr); err == nil {
			t.Fatal("SCT with overflowing uint64 timestamp verified")
		}
	})
}

func TestEd25519phAndRekorV2BodyEnforcement(t *testing.T) {
	t.Run("PKIX_ED25519_PH log verifies Ed25519ph SET and rejects pure Ed25519", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(spki)
		logIDHex := hex.EncodeToString(sum[:])
		now := time.Now().Truncate(time.Second)

		doc := map[string]any{
			"mediaType": trustedRootMediaType01,
			"tlogs": []map[string]any{{
				"baseUrl":       "https://rekor.ed25519ph.invalid",
				"hashAlgorithm": "SHA2_256",
				"logId":         map[string]any{"keyId": base64.StdEncoding.EncodeToString(sum[:])},
				"publicKey": map[string]any{
					"rawBytes":   base64.StdEncoding.EncodeToString(spki),
					"keyDetails": "PKIX_ED25519_PH",
					"validFor":   map[string]any{"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
				},
			}},
		}
		rawRoot, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := ParseTrustedRoot(rawRoot)
		if err != nil {
			t.Fatal(err)
		}

		body := []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord"}`)
		payload, _ := json.Marshal(rekorSETPayload{
			Body:           base64.StdEncoding.EncodeToString(body),
			IntegratedTime: now.Unix(),
			LogIndex:       1,
			LogID:          logIDHex,
		})
		canonical, err := canonicalizeJSON(payload)
		if err != nil {
			t.Fatal(err)
		}
		phSum := sha512.Sum512(canonical)
		phSig, err := priv.Sign(rand.Reader, phSum[:], crypto.SHA512)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := verifyRekorSET(body, now.Unix(), 1, logIDHex, phSig, tr); err != nil {
			t.Fatalf("verifyRekorSET(Ed25519ph) = %v, want nil", err)
		}
		pureSig := ed25519.Sign(priv, canonical)
		if _, _, err := verifyRekorSET(body, now.Unix(), 1, logIDHex, pureSig, tr); err == nil {
			t.Fatal("verifyRekorSET(PKIX_ED25519_PH) accepted pure Ed25519 signature")
		}
	})

	t.Run("Rekor v2 bundle canonicalizedBody tampering and Ed25519ph leaf verification", func(t *testing.T) {
		// 1. Tampering canonicalizedBody in captured Rekor v2 vector fails closed.
		tr, err := LoadTrustedRoot("testdata/cosign-fixture-trusted-root.json")
		if err != nil {
			t.Fatal(err)
		}
		var rawBundle map[string]any
		if err := json.Unmarshal(readFixture(t, "cosign-fixture-v2-bundle.json"), &rawBundle); err != nil {
			t.Fatal(err)
		}
		vm := rawBundle["verificationMaterial"].(map[string]any)
		entries := vm["tlogEntries"].([]any)
		entry0 := entries[0].(map[string]any)
		entry0["canonicalizedBody"] = base64.StdEncoding.EncodeToString([]byte(`{}`))
		mutatedJSON, err := json.Marshal(rawBundle)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyImage(
			context.Background(),
			"sha256:4818f02852957cd2e54cd1f6d6303e96792add0a0694049202551205d439a03d",
			SigstoreBundle{JSON: mutatedJSON},
			Identity{Subject: "nikolas@greatlion.tech", Issuer: "https://accounts.google.com"},
			tr,
		); err == nil || !strings.Contains(err.Error(), "canonicalizedBody") {
			t.Fatalf("VerifyImage(tampered v2 canonicalizedBody) = %v, want canonicalizedBody mismatch", err)
		}

		// 2. End-to-end synthetic Rekor v2 bundle with Ed25519 leaf signed using Ed25519ph.
		now := time.Now().Truncate(time.Second)
		vs := newVirtualCA(t)
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		issDER, _ := asn1.MarshalWithParams(testIssuer, "utf8")
		leafTmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(901),
			NotBefore:      now.Add(-time.Minute),
			NotAfter:       now.Add(10 * time.Minute),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			EmailAddresses: []string{testSubject},
			ExtraExtensions: []pkix.Extension{
				{Id: oidFulcioIssuerV2(), Value: issDER},
			},
		}
		baseDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, vs.intermediate, edPub, vs.interKey)
		if err != nil {
			t.Fatal(err)
		}
		baseCert, _ := x509.ParseCertificate(baseDER)
		ctSPKI, _ := x509.MarshalPKIXPublicKey(&vs.ctKey.PublicKey)
		ctID := sha256.Sum256(ctSPKI)
		tsMillis := uint64(now.UnixMilli())
		sct := parsedSCT{Version: 0, LogID: ctID, Timestamp: tsMillis, HashAlg: 4, SigAlg: 3}
		sctIn, _ := serializeSCTSignatureInput(sct, vs.intermediate.RawSubjectPublicKeyInfo, baseCert.RawTBSCertificate)
		sctHash := sha256.Sum256(sctIn)
		sctSig, _ := ecdsa.SignASN1(rand.Reader, vs.ctKey, sctHash[:])
		var rawSCT, sctList []byte
		rawSCT = append(rawSCT, 0)
		rawSCT = append(rawSCT, ctID[:]...)
		rawSCT = binary.BigEndian.AppendUint64(rawSCT, tsMillis)
		rawSCT = binary.BigEndian.AppendUint16(rawSCT, 0)
		rawSCT = append(rawSCT, 4, 3)
		rawSCT = binary.BigEndian.AppendUint16(rawSCT, uint16(len(sctSig)))
		rawSCT = append(rawSCT, sctSig...)
		sctList = binary.BigEndian.AppendUint16(sctList, uint16(2+len(rawSCT)))
		sctList = binary.BigEndian.AppendUint16(sctList, uint16(len(rawSCT)))
		sctList = append(sctList, rawSCT...)
		asnSCT, _ := asn1.Marshal(sctList)
		leafTmpl.ExtraExtensions = append(leafTmpl.ExtraExtensions, pkix.Extension{Id: oidExtensionCTSCT(), Value: asnSCT})
		edLeafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, vs.intermediate, edPub, vs.interKey)
		if err != nil {
			t.Fatal(err)
		}
		edLeaf, _ := x509.ParseCertificate(edLeafDER)

		// TSA authority for v2 signed time.
		tsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tsaEKUVal := mustMarshalASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		tsaTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(902),
			Subject:               pkix.Name{CommonName: "test-tsa"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			ExtraExtensions: []pkix.Extension{{
				Id:       oidExtKeyUsage(),
				Critical: true,
				Value:    tsaEKUVal,
			}},
		}
		tsaDER, _ := x509.CreateCertificate(rand.Reader, tsaTmpl, tsaTmpl, &tsaKey.PublicKey, tsaKey)
		tsaCert, _ := x509.ParseCertificate(tsaDER)

		// Build TrustedRoot with Fulcio + CT + Rekor v2 + TSA.
		_, logPriv, _ := ed25519.GenerateKey(rand.Reader)
		logSPKI, _ := x509.MarshalPKIXPublicKey(logPriv.Public())
		logID := sha256.Sum256(logSPKI)
		rootDoc := map[string]any{
			"mediaType": trustedRootMediaType01,
			"tlogs": []map[string]any{{
				"baseUrl":       "https://rekor-v2.virtual.invalid",
				"hashAlgorithm": "SHA2_256",
				"logId":         map[string]any{"keyId": base64.StdEncoding.EncodeToString(logID[:])},
				"publicKey": map[string]any{
					"rawBytes":   base64.StdEncoding.EncodeToString(logSPKI),
					"keyDetails": "PKIX_ED25519",
					"validFor":   map[string]any{"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
				},
			}},
			"certificateAuthorities": []map[string]any{{
				"uri": "https://fulcio.virtual.invalid",
				"certChain": map[string]any{"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(vs.intermediate.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(vs.rootCert.Raw)},
				}},
				"validFor": map[string]any{"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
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
			"timestampAuthorities": []map[string]any{{
				"uri": "https://tsa.virtual.invalid",
				"certChain": map[string]any{"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(tsaCert.Raw)},
				}},
				"validFor": map[string]any{"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
			}},
		}
		rootBytes, _ := json.Marshal(rootDoc)
		v2Root, err := ParseTrustedRoot(rootBytes)
		if err != nil {
			t.Fatal(err)
		}

		const imgHex = "8d1b7cf2f8a1f2a1e1c4b5d0a2f2e8e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5"
		const imgDig = "sha256:" + imgHex
		stmt := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"img","digest":{"sha256":"` + imgHex + `"}}],"predicateType":"https://sigstore.dev/cosign/sign/v1","predicate":{}}`)
		const pType = "application/vnd.in-toto+json"
		pae := dssePAE(pType, stmt)
		paeSHA512 := sha512.Sum512(pae)
		dsseSig, err := edPriv.Sign(rand.Reader, paeSHA512[:], crypto.SHA512)
		if err != nil {
			t.Fatal(err)
		}

		v2EntryDoc := map[string]any{
			"apiVersion": "0.0.2",
			"kind":       "hashedrekord",
			"spec": map[string]any{
				"hashedRekordV002": map[string]any{
					"data": map[string]any{
						"algorithm": "SHA2_512",
						"digest":    base64.StdEncoding.EncodeToString(paeSHA512[:]),
					},
					"signature": map[string]any{
						"content": base64.StdEncoding.EncodeToString(dsseSig),
						"verifier": map[string]any{
							"keyDetails": "PKIX_ED25519_PH",
							"x509Certificate": map[string]any{
								"rawBytes": base64.StdEncoding.EncodeToString(edLeaf.Raw),
							},
						},
					},
				},
			},
		}
		v2Raw, _ := json.Marshal(v2EntryDoc)
		v2Canon, _ := canonicalizeJSON(v2Raw)
		leafHash := merkleLeafHash(v2Canon)
		sibling := merkleLeafHash([]byte("sibling"))
		treeRoot := merkleNodeHash(sibling[:], leafHash[:])
		origin := "rekor-v2.virtual.invalid"
		hint, _ := c2spKeyHint(origin, logPriv.Public())
		cpSigned, err := note.Sign(
			&note.Note{Text: fmt.Sprintf("%s\n2\n%s\n", origin, base64.StdEncoding.EncodeToString(treeRoot[:]))},
			testNoteSigner{name: origin, hint: hint, key: logPriv},
		)
		if err != nil {
			t.Fatal(err)
		}

		// Build RFC 3161 TimeStampResp with status = 1 (grantedWithMods) over dsseSig!
		tsrDER := buildTestRFC3161Token(t, dsseSig, now, 1, tsaCert, tsaKey)

		bundleDoc := map[string]any{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": map[string]any{
				"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(edLeaf.Raw)},
				"tlogEntries": []map[string]any{{
					"logIndex":          "1",
					"logId":             map[string]any{"keyId": base64.StdEncoding.EncodeToString(logID[:])},
					"kindVersion":       map[string]any{"kind": "hashedrekord", "version": "0.0.2"},
					"canonicalizedBody": base64.StdEncoding.EncodeToString(v2Canon),
					"inclusionProof": map[string]any{
						"logIndex":   "1",
						"treeSize":   "2",
						"rootHash":   base64.StdEncoding.EncodeToString(treeRoot[:]),
						"hashes":     []string{base64.StdEncoding.EncodeToString(sibling[:])},
						"checkpoint": map[string]any{"envelope": string(cpSigned)},
					},
				}},
				"timestampVerificationData": map[string]any{
					"rfc3161Timestamps": []map[string]any{{"signedTimestamp": base64.StdEncoding.EncodeToString(tsrDER)}},
				},
			},
			"dsseEnvelope": map[string]any{
				"payload":     base64.StdEncoding.EncodeToString(stmt),
				"payloadType": pType,
				"signatures":  []map[string]any{{"sig": base64.StdEncoding.EncodeToString(dsseSig)}},
			},
		}
		bundleBytes, _ := json.Marshal(bundleDoc)
		vi, err := VerifyImage(context.Background(), imgDig, SigstoreBundle{JSON: bundleBytes}, Identity{Issuer: testIssuer, Subject: testSubject}, v2Root)
		if err != nil {
			t.Fatalf("VerifyImage(Rekor v2 Ed25519ph + status=1 TSA) = %v, want nil", err)
		}
		if vi.RekorIntegratedTime != now.Unix() {
			t.Fatalf("signed time = %d, want %d", vi.RekorIntegratedTime, now.Unix())
		}

		// PKIStatus = 2 (rejection) must fail closed.
		rejectedTSR := buildTestRFC3161Token(t, dsseSig, now, 2, tsaCert, tsaKey)
		if _, err := verifyRFC3161Timestamp(rejectedTSR, dsseSig, v2Root.timestampAuthorities[0], v2Root); err == nil || !strings.Contains(err.Error(), "status 2") {
			t.Fatalf("verifyRFC3161Timestamp(status=2) = %v, want status 2 rejection", err)
		}

		// Non-critical EKU on a TSA leaf must fail closed per RFC 3161 §2.3.
		nonCritTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(903),
			Subject:      pkix.Name{CommonName: "noncrit-tsa"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		}
		nonCritDER, _ := x509.CreateCertificate(rand.Reader, nonCritTmpl, nonCritTmpl, &tsaKey.PublicKey, tsaKey)
		nonCritCert, _ := x509.ParseCertificate(nonCritDER)
		nonCritTSR := buildTestRFC3161Token(t, dsseSig, now, 0, nonCritCert, tsaKey)
		if _, err := verifyRFC3161Timestamp(nonCritTSR, dsseSig, &timestampAuthority{Root: nonCritCert, Leaf: nonCritCert}, nil); err == nil || !strings.Contains(err.Error(), "critical") {
			t.Fatalf("verifyRFC3161Timestamp(non-critical EKU) = %v, want critical-EKU rejection", err)
		}
	})
}

func TestCMSAlgorithmFamilyAndAttributeHardening(t *testing.T) {
	vs := newVirtualCA(t)
	leaf, key := vs.generateLeafCert(t, testSubject, testIssuer)
	payload := []byte("payload")
	validDER := signDetachedCMSDER(t, payload, []*x509.Certificate{leaf}, key, nil)

	t.Run("SignatureAlgorithm OID mismatching signer key family fails closed", func(t *testing.T) {
		for _, wrongOID := range []asn1.ObjectIdentifier{oidPubKeyEd25519(), oidRSASHA256()} {
			sd, err := parseSignedData(validDER)
			if err != nil {
				t.Fatal(err)
			}
			sd.SignerInfos[0].SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: wrongOID}
			mutDER := encodeSignedDataDER(t, sd)
			if _, _, _, err := verifyCMS(mutDER, payload, true, oidData(), nil); err == nil || !strings.Contains(err.Error(), "requires") {
				t.Fatalf("verifyCMS(wrong sigOID %v) = %v, want key-family error", wrongOID, err)
			}
		}
	})

	t.Run("ContentInfo Content without [0] EXPLICIT wrapper fails closed", func(t *testing.T) {
		sd, err := parseSignedData(validDER)
		if err != nil {
			t.Fatal(err)
		}
		sdDER := mustMarshalASN1(t, *sd)
		badCI := mustMarshalASN1(t, cmsContentInfo{
			ContentType: oidSignedData(),
			Content:     asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, IsCompound: false, Bytes: sdDER},
		})
		if _, err := parseSignedData(badCI); err == nil || !strings.Contains(err.Error(), "parse CMS") {
			t.Fatalf("parseSignedData(non-[0] ContentInfo) = %v, want parse-CMS error", err)
		}
	})

	t.Run("malformed or duplicate SigningCertificateV2 signed attribute fails closed", func(t *testing.T) {
		badAttr := makeCMSAttribute(t, oidAttrSigningCert(), 42)
		if err := verifyESSCertIDv2([]cmsAttribute{badAttr}, leaf); err == nil {
			t.Fatal("verifyESSCertIDv2(malformed SigningCertificateV2) = nil, want error")
		}
		if err := verifyESSCertIDv2([]cmsAttribute{badAttr, badAttr}, leaf); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("verifyESSCertIDv2(duplicate SigningCertificateV2) = %v, want duplicate error", err)
		}
	})
}

func buildTestRFC3161Token(t *testing.T, artifact []byte, genTime time.Time, status int, tsaLeaf *x509.Certificate, tsaKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	return buildTestRFC3161TokenWithChain(t, artifact, genTime, status, []*x509.Certificate{tsaLeaf}, tsaKey)
}

func buildTestRFC3161TokenWithChain(t *testing.T, artifact []byte, genTime time.Time, status int, chain []*x509.Certificate, tsaKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	tsaLeaf := chain[0]
	imprint := sha256.Sum256(artifact)
	sha256Alg := pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256(), Parameters: asn1.NullRawValue}
	tstInfo := struct {
		Version        int
		Policy         asn1.ObjectIdentifier
		MessageImprint rfc3161MessageImprint
		SerialNumber   *big.Int
		GenTime        time.Time `asn1:"generalized"`
	}{
		Version:        1,
		Policy:         asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
		MessageImprint: rfc3161MessageImprint{HashAlgorithm: sha256Alg, HashedMessage: imprint[:]},
		SerialNumber:   big.NewInt(1),
		GenTime:        genTime.UTC(),
	}
	tstBytes := mustMarshalASN1(t, tstInfo)
	tstOctet := mustMarshalASN1(t, tstBytes)

	tstDigest := sha256.Sum256(tstBytes)
	certHash := sha256.Sum256(tsaLeaf.Raw)
	scv2 := essSigningCertificateV2{Certs: []essCertIDv2{{CertHash: certHash[:]}}}
	a1 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrContentType(), oidTSTInfo()))
	a2 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrMsgDigest(), tstDigest[:]))
	a3 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrSigningCert(), scv2))
	attrs := append(append(a1, a2...), a3...)
	setDER := mustMarshalASN1(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrs})
	saSum := sha256.Sum256(setDER)
	sigBytes, err := ecdsa.SignASN1(rand.Reader, tsaKey, saSum[:])
	if err != nil {
		t.Fatal(err)
	}
	sidDER := mustMarshalASN1(t, cmsIssuerAndSerial{
		Issuer:       asn1.RawValue{FullBytes: tsaLeaf.RawIssuer},
		SerialNumber: tsaLeaf.SerialNumber,
	})
	tokenDER := encodeSignedDataDER(t, &cmsSignedData{
		Version:          3,
		DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mustMarshalASN1(t, sha256Alg)},
		EncapContentInfo: cmsEncapsulatedContentInfo{
			EContentType: oidTSTInfo(),
			EContent:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: tstOctet},
		},
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: concatCertsDER(chain)},
		SignerInfos: []cmsSignerInfo{{
			Version:            1,
			SID:                asn1.RawValue{FullBytes: sidDER},
			DigestAlgorithm:    sha256Alg,
			SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrs},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256()},
			Signature:          sigBytes,
		}},
	})
	return mustMarshalASN1(t, rfc3161TimeStampResp{
		Status:         rfc3161PKIStatusInfo{Status: status},
		TimeStampToken: asn1.RawValue{FullBytes: tokenDER},
	})
}
