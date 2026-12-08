package provenance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestBundleLogIndexBindingRegression(t *testing.T) {
	tr, err := LoadTrustedRoot("testdata/cosign-fixture-trusted-root.json")
	if err != nil {
		t.Fatal(err)
	}
	const (
		identity = "nikolas@greatlion.tech"
		issuer   = "https://accounts.google.com"
		v2Digest = "sha256:4818f02852957cd2e54cd1f6d6303e96792add0a0694049202551205d439a03d"
		v1Digest = "sha256:facb5564762d06aa0d30bba81be04b6d078cd289cb861e864dafd36a85322f28"
	)
	pol := Identity{Subject: identity, Issuer: issuer}

	mutateLogIndex := func(t *testing.T, raw []byte, newIdx string, stripPromise bool) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		vm := doc["verificationMaterial"].(map[string]any)
		entries := vm["tlogEntries"].([]any)
		entry := entries[0].(map[string]any)
		entry["logIndex"] = newIdx
		if stripPromise {
			delete(entry, "inclusionPromise")
		}
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	t.Run("Rekor v2 tampered top-level logIndex fails closed", func(t *testing.T) {
		raw, err := os.ReadFile("testdata/cosign-fixture-v2-bundle.json")
		if err != nil {
			t.Fatal(err)
		}
		tampered := mutateLogIndex(t, raw, "999999999", false)
		if _, err := VerifyImage(context.Background(), v2Digest, SigstoreBundle{JSON: tampered}, pol, tr); err == nil || !strings.Contains(err.Error(), "does not match inclusion proof logIndex") {
			t.Fatalf("VerifyImage(tampered v2 logIndex) = %v, want logIndex mismatch error", err)
		}
	})

	t.Run("promise-less Rekor v1 tampered top-level logIndex fails closed", func(t *testing.T) {
		raw, err := os.ReadFile("testdata/cosign-fixture-bundle.json")
		if err != nil {
			t.Fatal(err)
		}
		// Captured v1 bundle has global logIndex 2940469140 != shard inclusionProof.logIndex 2818564878.
		// Stripping the SET removes the only cryptographic binding for the global logIndex.
		noPromise := mutateLogIndex(t, raw, "2940469140", true)
		if _, err := VerifyImage(context.Background(), v1Digest, SigstoreBundle{JSON: noPromise}, pol, tr); err == nil || !strings.Contains(err.Error(), "does not match inclusion proof logIndex") {
			t.Fatalf("VerifyImage(promise-less v1 mismatched logIndex) = %v, want logIndex mismatch error", err)
		}
		// Matching top-level logIndex to the Merkle-verified shard index passes with the verified TSA time.
		matched := mutateLogIndex(t, raw, "2818564878", true)
		vi, err := VerifyImage(context.Background(), v1Digest, SigstoreBundle{JSON: matched}, pol, tr)
		if err != nil {
			t.Fatalf("VerifyImage(promise-less v1 matching logIndex) = %v, want nil", err)
		}
		if vi.RekorLogIndex != 2818564878 {
			t.Fatalf("RekorLogIndex = %d, want 2818564878", vi.RekorLogIndex)
		}
	})
}

func TestOpenPGPArmorSmugglingAndBlankBodyLines(t *testing.T) {
	entity, err := openpgp.NewEntity("Signer", "", "signer@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	var pubBuf bytes.Buffer
	w, err := armor.Encode(&pubBuf, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.Serialize(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	pubArmor := pubBuf.String()

	pinned, err := ParsePinnedKey(OpenPGP, pubArmor)
	if err != nil {
		t.Fatalf("ParsePinnedKey(valid) = %v", err)
	}

	payload := minimalTagPayload()
	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, entity, bytes.NewReader(payload), nil); err != nil {
		t.Fatal(err)
	}
	sigArmor := sigBuf.String()
	if !strings.HasSuffix(sigArmor, "\n") {
		sigArmor += "\n"
	}

	t.Run("unindented checksum line followed by smuggled line fails in key and sig", func(t *testing.T) {
		smuggle := func(block string) string {
			idx := strings.LastIndex(block, "\n-----END ")
			if idx < 0 {
				t.Fatal("missing footer")
			}
			// Ensure an unindented checksum line exists before injecting smuggled data.
			prefix := block[:idx]
			lastNL := strings.LastIndexByte(prefix, '\n')
			if lastNL < 0 || len(prefix[lastNL+1:]) != 5 || prefix[lastNL+1] != '=' {
				prefix += "\n=AAAA"
			}
			return prefix + "\nSMUGGLED_UNREAD_BYTES" + block[idx:]
		}
		if _, err := ParsePinnedKey(OpenPGP, smuggle(pubArmor)); err == nil || !strings.Contains(err.Error(), "follows the armor checksum") {
			t.Fatalf("ParsePinnedKey(smuggled after checksum) = %v, want checksum-trailing rejection", err)
		}
		obj := Object{Kind: Tag, Format: SHA1, Raw: append(append([]byte(nil), payload...), smuggle(sigArmor)...)}
		if _, err := VerifyPinned(obj, []PinnedKey{pinned}); err == nil || !strings.Contains(err.Error(), "follows the armor checksum") {
			t.Fatalf("VerifyPinned(smuggled after checksum) = %v, want checksum-trailing rejection", err)
		}
	})

	t.Run("malformed checksum line fails closed", func(t *testing.T) {
		idx := strings.LastIndex(sigArmor, "\n-----END ")
		prefix := sigArmor[:idx]
		if lastNL := strings.LastIndexByte(prefix, '\n'); lastNL >= 0 && len(prefix[lastNL+1:]) == 5 && prefix[lastNL+1] == '=' {
			prefix = prefix[:lastNL]
		}
		bad := prefix + "\n=!!!!" + sigArmor[idx:]
		if err := linesAsWritten([]byte(bad)); err == nil || !strings.Contains(err.Error(), "malformed armor checksum") {
			t.Fatalf("linesAsWritten(bad checksum chars) = %v, want malformed-checksum error", err)
		}
	})

	t.Run("blank line inside base64 body fails closed", func(t *testing.T) {
		bodySep := strings.Index(sigArmor, "\n\n")
		if bodySep < 0 {
			t.Fatal("missing body separator")
		}
		firstBodyNL := strings.IndexByte(sigArmor[bodySep+2:], '\n')
		if firstBodyNL < 0 {
			t.Fatal("missing body newline")
		}
		insertAt := bodySep + 2 + firstBodyNL + 1
		withBlank := sigArmor[:insertAt] + "\n" + sigArmor[insertAt:]
		obj := Object{Kind: Tag, Format: SHA1, Raw: append(append([]byte(nil), payload...), withBlank...)}
		if _, err := VerifyPinned(obj, []PinnedKey{pinned}); err == nil || !strings.Contains(err.Error(), "is blank") {
			t.Fatalf("VerifyPinned(blank body line) = %v, want blank-line rejection", err)
		}
	})

	t.Run("missing footer or missing body fails closed", func(t *testing.T) {
		if err := linesAsWritten([]byte("-----BEGIN PGP SIGNATURE-----\n\nAAAA")); err == nil || !strings.Contains(err.Error(), "no footer") {
			t.Fatalf("linesAsWritten(no footer) = %v, want missing-footer error", err)
		}
		if err := linesAsWritten([]byte("-----BEGIN PGP SIGNATURE-----\n-----END PGP SIGNATURE-----\n")); err == nil || !strings.Contains(err.Error(), "no body") {
			t.Fatalf("linesAsWritten(no body) = %v, want missing-body error", err)
		}
	})
}

func TestSplitCandidateSignaturesTagDoSBounds(t *testing.T) {
	header := minimalTagPayload()

	t.Run("many unclosed BEGIN markers stay linear", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(header)
		for range 5000 {
			buf.WriteString("-----BEGIN PGP SIGNATURE-----\n")
		}
		buf.WriteString("unclosed tail\n")
		start := time.Now()
		cands, err := splitCandidateSignatures(Object{Kind: Tag, Format: SHA1, Raw: buf.Bytes()})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("splitCandidateSignatures = %v", err)
		}
		if len(cands) != 1 {
			t.Fatalf("got %d candidates, want 1 fallback", len(cands))
		}
		if elapsed > 2*time.Second {
			t.Fatalf("splitCandidateSignatures took %v on 5000 markers (expected linear time)", elapsed)
		}
	})

	t.Run("many trailing blocks allocate linearly without O(N^2) prefix copies", func(t *testing.T) {
		const nBlocks = 2000
		const block = "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"
		var buf bytes.Buffer
		buf.Write(header)
		for range nBlocks {
			buf.WriteString(block)
		}
		raw := buf.Bytes()
		start := time.Now()
		cands, err := splitCandidateSignatures(Object{Kind: Tag, Format: SHA1, Raw: raw})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("splitCandidateSignatures = %v", err)
		}
		if len(cands) != 2*nBlocks-1 {
			t.Fatalf("got %d candidates, want %d", len(cands), 2*nBlocks-1)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("splitCandidateSignatures took %v on %d blocks", elapsed, nBlocks)
		}
		// Verify exact base and sequential prefix payload slicing.
		if !bytes.Equal(cands[0].payload, header) {
			t.Fatalf("first candidate payload mismatch")
		}
		wantLastPrefix := append(append([]byte(nil), header...), bytes.Repeat([]byte(block), nBlocks-1)...)
		if !bytes.Equal(cands[len(cands)-1].payload, wantLastPrefix) {
			t.Fatalf("last sequential candidate payload length = %d, want %d", len(cands[len(cands)-1].payload), len(wantLastPrefix))
		}
	})

	t.Run("preceding garbage, nested BEGIN, duplicate END, and non-signature blocks handled cleanly", func(t *testing.T) {
		const (
			sigA = "-----BEGIN SSH SIGNATURE-----\nAAA\n-----END SSH SIGNATURE-----\n"
			sigB = "-----BEGIN PGP SIGNATURE-----\nBBB\n-----END PGP SIGNATURE-----\n"
		)
		cases := []struct {
			name      string
			body      string
			wantCands int
		}{
			{
				name:      "non-signature block before two signature blocks is skipped",
				body:      "-----BEGIN PUBLIC KEY-----\nPK\n-----END PUBLIC KEY-----\n" + sigA + sigB,
				wantCands: 3, // base+sigA, base+sigB, prefix(base+sigA)+sigB
			},
			{
				name:      "unclosed BEGIN before two clean blocks still finds the clean suffix",
				body:      "-----BEGIN PGP SIGNATURE-----\norphan\n" + sigA + sigB,
				wantCands: 3,
			},
			{
				name:      "duplicate END inside block breaks suffix cleanliness",
				body:      "-----BEGIN SSH SIGNATURE-----\nAAA\n-----END SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n",
				wantCands: 1,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				raw := append(append([]byte(nil), header...), tc.body...)
				cands, err := splitCandidateSignatures(Object{Kind: Tag, Format: SHA1, Raw: raw})
				if err != nil {
					t.Fatalf("splitCandidateSignatures = %v", err)
				}
				if len(cands) != tc.wantCands {
					t.Fatalf("got %d candidates, want %d", len(cands), tc.wantCands)
				}
			})
		}
	})
}

func TestIdentityUnterminatedQuoteRejected(t *testing.T) {
	bad := []Identity{
		{Issuer: "https://accounts.example.com", SubjectRegex: `a\Q`},
		{IssuerRegex: `\Qhttps://accounts.example.com`, Subject: "signer@example.com"},
		{Issuer: "https://accounts.example.com", SubjectRegex: `prefix\Qliteral`},
	}
	for _, id := range bad {
		if err := id.Validate(); err == nil {
			t.Fatalf("Identity(%+v).Validate() = nil, want error for unterminated \\Q", id)
		}
	}
	good := Identity{Issuer: "https://accounts.example.com", SubjectRegex: `\Qa+b\E@example\.com`}
	cid, err := good.compile()
	if err != nil {
		t.Fatalf("compile(balanced \\Q..\\E) = %v", err)
	}
	if !cid.subject.match("a+b@example.com") || cid.subject.match("aaab@example.com") {
		t.Fatal("balanced \\Q..\\E regex did not match literally")
	}
}

func TestJSONInt64StrictStringParsing(t *testing.T) {
	rejects := []string{`"null"`, `" 42 "`, `"42abc"`, `"+1e2"`, `"1.5"`, `true`, `{}`}
	for _, raw := range rejects {
		var j jsonInt64
		if err := json.Unmarshal([]byte(raw), &j); err == nil {
			t.Fatalf("jsonInt64.UnmarshalJSON(%s) = %+v, want error", raw, j)
		}
	}
	var j jsonInt64
	if err := json.Unmarshal([]byte(`"2940469140"`), &j); err != nil || !j.Set || j.Value != 2940469140 {
		t.Fatalf("jsonInt64 valid string = (%+v, %v)", j, err)
	}
	var empty jsonInt64
	if err := json.Unmarshal([]byte(`""`), &empty); err != nil || empty.Set {
		t.Fatalf("jsonInt64 empty string = (%+v, %v)", empty, err)
	}
	var nullVal jsonInt64
	if err := json.Unmarshal([]byte(`null`), &nullVal); err != nil || nullVal.Set {
		t.Fatalf("jsonInt64 JSON null = (%+v, %v)", nullVal, err)
	}
}

func TestHasImageTimeAndCertOneofHardening(t *testing.T) {
	t.Run("whitespace-only SET base64 reports false, not true", func(t *testing.T) {
		raw := []byte(`{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": {
				"certificate": {"rawBytes": "AQ=="},
				"tlogEntries": [{"inclusionPromise": {"signedEntryTimestamp": "\n"}}]
			},
			"dsseEnvelope": {"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "AQ=="}]}
		}`)
		got, err := HasImageTime(SigstoreBundle{JSON: raw})
		if err != nil || got {
			t.Fatalf("HasImageTime(whitespace-only SET) = (%v, %v), want (false, nil)", got, err)
		}
	})

	t.Run("bundle missing dsseEnvelope or certificate fails closed", func(t *testing.T) {
		noDSSE := []byte(`{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": {"certificate": {"rawBytes": "AQ=="}}
		}`)
		if _, err := HasImageTime(SigstoreBundle{JSON: noDSSE}); err == nil {
			t.Fatal("HasImageTime(missing dsseEnvelope) = nil, want error")
		}
		noCert := []byte(`{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": {},
			"dsseEnvelope": {"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "AQ=="}]}
		}`)
		if _, err := HasImageTime(SigstoreBundle{JSON: noCert}); err == nil {
			t.Fatal("HasImageTime(missing certificate) = nil, want error")
		}
	})

	t.Run("bundle setting both certificate and x509CertificateChain fails closed", func(t *testing.T) {
		both := []byte(`{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": {
				"certificate": {"rawBytes": "AQ=="},
				"x509CertificateChain": {"certificates": [{"rawBytes": "AQ=="}]}
			},
			"dsseEnvelope": {"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "AQ=="}]}
		}`)
		if _, err := HasImageTime(SigstoreBundle{JSON: both}); err == nil || !strings.Contains(err.Error(), "both certificate and x509CertificateChain") {
			t.Fatalf("HasImageTime(both cert fields) = %v, want oneof error", err)
		}
		sb, err := parseBundleJSON(both)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := extractBundleCerts(sb.VerificationMaterial); err == nil || !strings.Contains(err.Error(), "both certificate and x509CertificateChain") {
			t.Fatalf("extractBundleCerts(both cert fields) = %v, want oneof error", err)
		}
	})

	t.Run("envelope with whitespace-only RekorBundle reports false", func(t *testing.T) {
		env := SimpleSigningEnvelope{
			Payload:     []byte("{}"),
			Signature:   "AQ==",
			Certificate: "cert",
			RekorBundle: "  \n\t ",
		}
		got, err := HasImageTime(env)
		if err != nil || got {
			t.Fatalf("HasImageTime(whitespace RekorBundle) = (%v, %v), want (false, nil)", got, err)
		}
	})
}

func TestTrustedRootDuplicateLogIDAndExactRSABits(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyID := sha256.Sum256(spki)
	b64Pub := base64.StdEncoding.EncodeToString(spki)
	b64ID := base64.StdEncoding.EncodeToString(keyID[:])

	t.Run("duplicate logId.keyId rejected", func(t *testing.T) {
		entry := map[string]any{
			"baseUrl":       "https://rekor.example.com",
			"hashAlgorithm": "SHA2_256",
			"logId":         map[string]any{"keyId": b64ID},
			"publicKey": map[string]any{
				"rawBytes":   b64Pub,
				"keyDetails": "PKIX_RSA_PKCS1V15_2048_SHA256",
				"validFor":   map[string]any{"start": "2024-01-01T00:00:00Z"},
			},
		}
		raw, _ := json.Marshal(map[string]any{
			"mediaType": trustedRootMediaType01,
			"tlogs":     []any{entry, entry},
		})
		if _, err := ParseTrustedRoot(raw); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("ParseTrustedRoot(duplicate tlog) = %v, want duplicate error", err)
		}
	})

	t.Run("mismatched RSA modulus bit-length vs keyDetails rejected", func(t *testing.T) {
		for _, details := range []string{
			"PKIX_RSA_PKCS1V15_3072_SHA256",
			"PKIX_RSA_PKCS1V15_4096_SHA256",
			"PKIX_RSA_PSS_3072_SHA256",
			"PKIX_RSA_PSS_4096_SHA256",
		} {
			raw, _ := json.Marshal(map[string]any{
				"mediaType": trustedRootMediaType01,
				"tlogs": []any{map[string]any{
					"baseUrl":       "https://rekor.example.com",
					"hashAlgorithm": "SHA2_256",
					"logId":         map[string]any{"keyId": b64ID},
					"publicKey": map[string]any{
						"rawBytes":   b64Pub,
						"keyDetails": details,
						"validFor":   map[string]any{"start": "2024-01-01T00:00:00Z"},
					},
				}},
			})
			if _, err := ParseTrustedRoot(raw); err == nil {
				t.Fatalf("ParseTrustedRoot(2048-bit key with %s) = nil, want error", details)
			}
		}
		// Exact 2048-bit match succeeds.
		rawOK, _ := json.Marshal(map[string]any{
			"mediaType": trustedRootMediaType01,
			"tlogs": []any{map[string]any{
				"baseUrl":       "https://rekor.example.com",
				"hashAlgorithm": "SHA2_256",
				"logId":         map[string]any{"keyId": b64ID},
				"publicKey": map[string]any{
					"rawBytes":   b64Pub,
					"keyDetails": "PKIX_RSA_PKCS1V15_2048_SHA256",
					"validFor":   map[string]any{"start": "2024-01-01T00:00:00Z"},
				},
			}},
		})
		if _, err := ParseTrustedRoot(rawOK); err != nil {
			t.Fatalf("ParseTrustedRoot(exact 2048-bit match) = %v, want nil", err)
		}
	})
}

func TestNoNilFormattedErrorsAndContextGuards(t *testing.T) {
	emptyTR, err := ParseTrustedRoot([]byte(`{"mediaType":"` + trustedRootMediaType01 + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyTimestamps(context.Background(), [][]byte{{0x30, 0x00}}, []byte("sig"), emptyTR); err == nil ||
		strings.Contains(err.Error(), "<nil>") || !strings.Contains(err.Error(), "no timestamp authorities") {
		t.Fatalf("verifyTimestamps(0 TSAs) = %v, want clean no-TSA error", err)
	}

	envEmptySig := SimpleSigningEnvelope{
		Payload:     []byte(`{"critical":{"type":"cosign container image signature","image":{"docker-manifest-digest":"sha256:` + strings.Repeat("aa", 32) + `"}}}`),
		Signature:   "\n",
		Certificate: "cert",
		RekorBundle: "{}",
	}
	if _, _, _, err := verifyEnvelope(context.Background(), envEmptySig, "sha256", bytes.Repeat([]byte{0xaa}, 32), emptyTR); err == nil ||
		strings.Contains(err.Error(), "<nil>") || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("verifyEnvelope(empty decoded sig) = %v, want empty-signature error", err)
	}

	envKeyEmptySig := SimpleSigningEnvelope{
		Payload:   envEmptySig.Payload,
		Signature: "\n",
	}
	if _, err := verifyImageEnvelopePinned(envKeyEmptySig, "sha256", bytes.Repeat([]byte{0xaa}, 32), "sha256:"+strings.Repeat("aa", 32), nil); err == nil ||
		strings.Contains(err.Error(), "<nil>") || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("verifyImageEnvelopePinned(empty decoded sig) = %v, want empty-signature error", err)
	}

	// Canceled context fails immediately across all context-accepting entry points.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Verify(cctx, Object{}, Identity{}, emptyTR, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("Verify(canceled) = %v, want context.Canceled", err)
	}
	if _, err := VerifyImage(cctx, "sha256:aa", nil, Identity{}, emptyTR); !errors.Is(err, context.Canceled) {
		t.Fatalf("VerifyImage(canceled) = %v, want context.Canceled", err)
	}
	if _, err := VerifyImageCarriers(cctx, "sha256:aa", nil, Policy{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("VerifyImageCarriers(canceled) = %v, want context.Canceled", err)
	}
	if _, err := HashedRekordBody(cctx, nil, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("HashedRekordBody(canceled) = %v, want context.Canceled", err)
	}
	if _, err := verifyTimestamps(cctx, [][]byte{{0x30}}, []byte("sig"), emptyTR); !errors.Is(err, context.Canceled) {
		t.Fatalf("verifyTimestamps(canceled) = %v, want context.Canceled", err)
	}
	// Nil context is accepted without panicking.
	if _, err := Verify(nil, Object{}, Identity{}, emptyTR, false); err == nil { //nolint:staticcheck // intentional nil ctx check
		t.Fatal("Verify(nil ctx, empty obj) = nil, want validation error")
	}
	if _, err := VerifyImage(nil, "bad", nil, Identity{}, emptyTR); err == nil { //nolint:staticcheck // intentional nil ctx check
		t.Fatal("VerifyImage(nil ctx, bad digest) = nil, want validation error")
	}
}

func TestProtocolHardeningEdgeCases(t *testing.T) {
	t.Run("oneArmoredBlock rejects footer at offset 0 without panic", func(t *testing.T) {
		if err := oneArmoredBlock([]byte("-----END FOO-----"), "FOO", "block"); err == nil {
			t.Fatal("oneArmoredBlock(footer at 0) = nil, want error")
		}
	})

	t.Run("RFC 3161 intermediate-only embedded certs still locate pinned TSA leaf", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		rootTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "tsa-root"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
		rootCert, _ := x509.ParseCertificate(rootDER)

		interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		interTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "tsa-inter"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		interDER, _ := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
		interCert, _ := x509.ParseCertificate(interDER)

		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tsaEKUVal := mustMarshalASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "tsa-leaf"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{
				Id:       oidExtKeyUsage(),
				Critical: true,
				Value:    tsaEKUVal,
			}},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
		leafCert, _ := x509.ParseCertificate(leafDER)

		// Build a valid token with both leaf and intermediate, then strip the leaf from SignedData.Certificates
		// leaving ONLY the intermediate embedded in the token.
		fullTSR := buildTestRFC3161TokenWithChain(t, []byte("sig"), now, 0, []*x509.Certificate{leafCert, interCert}, leafKey)
		var resp rfc3161TimeStampResp
		if _, err := asn1.Unmarshal(fullTSR, &resp); err != nil {
			t.Fatal(err)
		}
		sd, err := parseSignedData(resp.TimeStampToken.FullBytes)
		if err != nil {
			t.Fatal(err)
		}
		sd.Certificates = asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      interCert.Raw,
		}
		resp.TimeStampToken = asn1.RawValue{FullBytes: encodeSignedDataDER(t, sd)}
		interOnlyTSR := mustMarshalASN1(t, resp)

		tsa := &timestampAuthority{
			Root:          rootCert,
			Intermediates: []*x509.Certificate{interCert},
			Leaf:          leafCert,
		}
		got, err := verifyRFC3161Timestamp(interOnlyTSR, []byte("sig"), tsa, nil)
		if err != nil || !got.Equal(now) {
			t.Fatalf("verifyRFC3161Timestamp(intermediate-only token) = (%v, %v), want %v", got, err, now)
		}
	})

	t.Run("parseTSTInfo rejects UTCTime genTime", func(t *testing.T) {
		sha256Alg := pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256(), Parameters: asn1.NullRawValue}
		utcTST := struct {
			Version        int
			Policy         asn1.ObjectIdentifier
			MessageImprint rfc3161MessageImprint
			SerialNumber   *big.Int
			GenTime        time.Time // default marshaling uses UTCTime for years < 2050
		}{
			Version:        1,
			Policy:         asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
			MessageImprint: rfc3161MessageImprint{HashAlgorithm: sha256Alg, HashedMessage: bytes.Repeat([]byte{1}, 32)},
			SerialNumber:   big.NewInt(1),
			GenTime:        time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		der := mustMarshalASN1(t, utcTST)
		if _, err := parseTSTInfo(der); err == nil {
			t.Fatal("parseTSTInfo(UTCTime) = nil, want GeneralizedTime rejection")
		}
	})

	t.Run("RFC 3161 token without SigningCertificateV2 fails closed", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		tsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tsaEKUVal := mustMarshalASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		tsaTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(10),
			Subject:      pkix.Name{CommonName: "no-scv2-tsa"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{
				Id:       oidExtKeyUsage(),
				Critical: true,
				Value:    tsaEKUVal,
			}},
		}
		tsaDER, _ := x509.CreateCertificate(rand.Reader, tsaTmpl, tsaTmpl, &tsaKey.PublicKey, tsaKey)
		tsaCert, _ := x509.ParseCertificate(tsaDER)

		// Build a TimeStampToken without SigningCertificateV2.
		sha256Alg := pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256(), Parameters: asn1.NullRawValue}
		imprint := sha256.Sum256([]byte("sig"))
		tstBytes := mustMarshalASN1(t, struct {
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
			GenTime:        now,
		})
		tstOctet := mustMarshalASN1(t, tstBytes)
		tstDigest := sha256.Sum256(tstBytes)
		a1 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrContentType(), oidTSTInfo()))
		a2 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrMsgDigest(), tstDigest[:]))
		attrs := append(a1, a2...)
		setDER := mustMarshalASN1(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrs})
		saSum := sha256.Sum256(setDER)
		sigBytes, _ := ecdsa.SignASN1(rand.Reader, tsaKey, saSum[:])
		sidDER := mustMarshalASN1(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: tsaCert.RawIssuer}, SerialNumber: tsaCert.SerialNumber})
		tokenDER := encodeSignedDataDER(t, &cmsSignedData{
			Version:          3,
			DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mustMarshalASN1(t, sha256Alg)},
			EncapContentInfo: cmsEncapsulatedContentInfo{
				EContentType: oidTSTInfo(),
				EContent:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: tstOctet},
			},
			Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: tsaCert.Raw},
			SignerInfos: []cmsSignerInfo{{
				Version:            1,
				SID:                asn1.RawValue{FullBytes: sidDER},
				DigestAlgorithm:    sha256Alg,
				SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrs},
				SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256()},
				Signature:          sigBytes,
			}},
		})
		tsr := mustMarshalASN1(t, rfc3161TimeStampResp{
			Status:         rfc3161PKIStatusInfo{Status: 0},
			TimeStampToken: asn1.RawValue{FullBytes: tokenDER},
		})
		if _, err := verifyRFC3161Timestamp(tsr, []byte("sig"), &timestampAuthority{Root: tsaCert, Leaf: tsaCert}, nil); err == nil || !strings.Contains(err.Error(), "SigningCertificateV2") {
			t.Fatalf("verifyRFC3161Timestamp(missing SigningCertificateV2) = %v, want SigningCertificateV2 error", err)
		}
	})

	t.Run("oversized Merkle proof hashes capped in JSON and protobuf", func(t *testing.T) {
		many := make([]string, maxMerkleProofHashes+1)
		for i := range many {
			many[i] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 32))
		}
		entry := bundleTLogEntryJSON{
			LogIndex:      jsonInt64{Value: 1, Set: true},
			LogID:         &logIDJSON{KeyID: "AQ=="},
			KindVersion:   &bundleKindVersionJSON{Kind: "hashedrekord", Version: "0.0.1"},
			CanonicalBody: "e30=",
			InclusionProof: &bundleInclusionProof{
				LogIndex: jsonInt64{Value: 1, Set: true},
				TreeSize: jsonInt64{Value: 2, Set: true},
				RootHash: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
				Hashes:   many,
			},
		}
		if _, err := entry.toRekorLogEntry(); err == nil || !strings.Contains(err.Error(), "too many hashes") {
			t.Fatalf("toRekorLogEntry(65 hashes) = %v, want cap error", err)
		}
		rawHashes := make([][]byte, maxMerkleProofHashes+1)
		for i := range rawHashes {
			rawHashes[i] = bytes.Repeat([]byte{byte(i)}, 32)
		}
		protoBytes := encodeTransparencyLogEntryProto(&rekorLogEntry{
			LogIndex: 1,
			InclusionProof: &rekorInclusionProof{
				LogIndex: 1,
				TreeSize: 2,
				RootHash: bytes.Repeat([]byte{1}, 32),
				Hashes:   rawHashes,
			},
		})
		if _, err := decodeTransparencyLogEntryProto(protoBytes); err == nil || !strings.Contains(err.Error(), "too many hashes") {
			t.Fatalf("decodeTransparencyLogEntryProto(65 hashes) = %v, want cap error", err)
		}
	})

	t.Run("OpenPGP expired earlier copy does not shadow refreshed valid copy, and lapsed back-sig fails", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		created := now.Add(-2 * time.Hour)
		expiredLife := uint32(60) // expired 1m after creation
		cfg := &packet.Config{Time: func() time.Time { return created }}
		entity, err := openpgp.NewEntity("Rotator", "", "rotator@example.com", cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Sign payload at 'now' (2h after creation).
		payload := minimalTagPayload()
		var sigBuf bytes.Buffer
		signCfg := &packet.Config{Time: func() time.Time { return now }}
		if err := openpgp.ArmoredDetachSign(&sigBuf, entity, bytes.NewReader(payload), signCfg); err != nil {
			t.Fatal(err)
		}
		sigArmor := sigBuf.Bytes()
		if !bytes.HasSuffix(sigArmor, []byte("\n")) {
			sigArmor = append(sigArmor, '\n')
		}

		// Serialize refreshed (non-expiring) copy.
		serializePub := func(e *openpgp.Entity) PinnedKey {
			var b bytes.Buffer
			w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Serialize(w); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			pk, err := ParsePinnedKey(OpenPGP, b.String())
			if err != nil {
				t.Fatal(err)
			}
			return pk
		}
		validKey := serializePub(entity)

		// Re-sign identity with expired key lifetime to build an older expired copy of the same key.
		expiredKey := serializePub(entity)
		primarySig, _ := expiredKey.pgp.PrimarySelfSignature()
		primarySig.KeyLifetimeSecs = &expiredLife

		obj := Object{Kind: Tag, Format: SHA1, Raw: append(append([]byte(nil), payload...), sigArmor...)}
		// Expired copy alone fails.
		if _, err := VerifyPinned(obj, []PinnedKey{expiredKey}); !errors.Is(err, ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(expired copy only) = %v, want ErrUnpinnedKey", err)
		}
		// Expired copy ahead of refreshed valid copy MUST still verify against the refreshed copy.
		if vk, err := VerifyPinned(obj, []PinnedKey{expiredKey, validKey}); err != nil || vk.Fingerprint != validKey.Fingerprint() {
			t.Fatalf("VerifyPinned([expired, valid]) = (%+v, %v), want valid match", vk, err)
		}

		// Lapsed subkey back-signature fails closed in openPGPValidAt.
		backLife := uint32(60)
		subKey := &openpgp.Key{
			Entity:    validKey.pgp,
			PublicKey: &packet.PublicKey{CreationTime: created, IsSubkey: true},
			SelfSignature: &packet.Signature{
				CreationTime: created,
				EmbeddedSignature: &packet.Signature{
					CreationTime:    created,
					SigLifetimeSecs: &backLife,
				},
			},
		}
		if err := openPGPValidAt(subKey, now); err == nil || !strings.Contains(err.Error(), "back-signature had lapsed") {
			t.Fatalf("openPGPValidAt(lapsed back-sig) = %v, want back-signature lapsed error", err)
		}
	})

	t.Run("HashedRekordBody and verifyEnvelope use SHA-256 for ECDSA P-384 and P-521", func(t *testing.T) {
		msg := []byte("hashedrekord p384/p521 message")
		for _, tc := range []struct {
			name      string
			curve     elliptic.Curve
			wrongHash crypto.Hash
		}{
			{"P-384", elliptic.P384(), crypto.SHA384},
			{"P-521", elliptic.P521(), crypto.SHA512},
		} {
			t.Run(tc.name, func(t *testing.T) {
				key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				tmpl := &x509.Certificate{
					SerialNumber: big.NewInt(1),
					Subject:      pkix.Name{CommonName: tc.name},
					NotBefore:    time.Now().Add(-time.Hour),
					NotAfter:     time.Now().Add(time.Hour),
				}
				der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
				if err != nil {
					t.Fatal(err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				h256 := sha256.Sum256(msg)
				goodSig, err := ecdsa.SignASN1(rand.Reader, key, h256[:])
				if err != nil {
					t.Fatal(err)
				}
				body, err := HashedRekordBody(context.Background(), msg, goodSig, cert)
				if err != nil || !bytes.Contains(body, []byte(`"algorithm":"sha256"`)) {
					t.Fatalf("HashedRekordBody(%s+SHA256) = (%q, %v), want sha256 body", tc.name, body, err)
				}
				wh := tc.wrongHash.New()
				wh.Write(msg)
				wrongSig, err := ecdsa.SignASN1(rand.Reader, key, wh.Sum(nil))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := HashedRekordBody(context.Background(), msg, wrongSig, cert); err == nil {
					t.Fatalf("HashedRekordBody(%s+%v) = nil, want rejection", tc.name, tc.wrongHash)
				}

				// Also verify verifyEnvelope enforces SHA-256 (matching hashedrekord/0.0.1):
				// goodSig passes signature verification and reaches the Rekor bundle stage,
				// whereas wrongSig fails immediately at signature verification.
				certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
				digestHex := strings.Repeat("aa", 32)
				payload := []byte(`{"critical":{"type":"cosign container image signature","image":{"docker-manifest-digest":"sha256:` + digestHex + `"}}}`)
				ph256 := sha256.Sum256(payload)
				envGoodSig, _ := ecdsa.SignASN1(rand.Reader, key, ph256[:])
				pwh := tc.wrongHash.New()
				pwh.Write(payload)
				envWrongSig, _ := ecdsa.SignASN1(rand.Reader, key, pwh.Sum(nil))
				emptyTR, _ := ParseTrustedRoot([]byte(`{"mediaType":"` + trustedRootMediaType01 + `"}`))
				_, _, _, err = verifyEnvelope(context.Background(), SimpleSigningEnvelope{
					Payload:     payload,
					Signature:   base64.StdEncoding.EncodeToString(envGoodSig),
					Certificate: certPEM,
					RekorBundle: `{}`,
				}, "sha256", bytes.Repeat([]byte{0xaa}, 32), emptyTR)
				if err == nil || strings.Contains(err.Error(), "signature over the payload") {
					t.Fatalf("verifyEnvelope(%s+SHA256) = %v, want failure past signature verification", tc.name, err)
				}
				_, _, _, err = verifyEnvelope(context.Background(), SimpleSigningEnvelope{
					Payload:     payload,
					Signature:   base64.StdEncoding.EncodeToString(envWrongSig),
					Certificate: certPEM,
					RekorBundle: `{}`,
				}, "sha256", bytes.Repeat([]byte{0xaa}, 32), emptyTR)
				if err == nil || !strings.Contains(err.Error(), "signature over the payload") {
					t.Fatalf("verifyEnvelope(%s+%v) = %v, want signature over the payload failure", tc.name, tc.wrongHash, err)
				}
			})
		}
	})

	t.Run("decodeTransparencyLogEntryProto rejects wire types 1 and 5 on known fields", func(t *testing.T) {
		// Top-level field 1 (logIndex, varint) encoded with wire type 1 (64-bit).
		wire1Top := append([]byte{(1 << 3) | 1}, make([]byte, 8)...)
		if _, err := decodeTransparencyLogEntryProto(wire1Top); err == nil || !strings.Contains(err.Error(), "wire mismatch") {
			t.Fatalf("wire 1 on field 1 = %v, want wire mismatch", err)
		}
		// Top-level field 2 (logId, bytes) encoded with wire type 5 (32-bit).
		wire5Top := append([]byte{(2 << 3) | 5}, make([]byte, 4)...)
		if _, err := decodeTransparencyLogEntryProto(wire5Top); err == nil || !strings.Contains(err.Error(), "wire mismatch") {
			t.Fatalf("wire 5 on field 2 = %v, want wire mismatch", err)
		}
		// Nested logId field 1 encoded with wire type 1.
		nestedWire1 := appendProtoBytesField(nil, 2, append([]byte{(1 << 3) | 1}, make([]byte, 8)...))
		if _, err := decodeTransparencyLogEntryProto(nestedWire1); err == nil || !strings.Contains(err.Error(), "wire mismatch") {
			t.Fatalf("wire 1 on nested logId.keyId = %v, want wire mismatch", err)
		}
		// Unknown field 99 with wire type 1 and 5 is ignored cleanly.
		unk := append([]byte{}, binary.AppendUvarint(nil, (99<<3)|1)...)
		unk = append(unk, make([]byte, 8)...)
		unk = binary.AppendUvarint(unk, (100<<3)|5)
		unk = append(unk, make([]byte, 4)...)
		if _, err := decodeTransparencyLogEntryProto(unk); err != nil {
			t.Fatalf("unknown fields with wire 1 and 5 = %v, want nil", err)
		}
	})

	t.Run("OpenPGP armor checksum rejects padded 1- and 2-byte base64", func(t *testing.T) {
		for _, badSum := range []string{"=AA==", "=AAA="} {
			armored := "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n" + badSum + "\n-----END PGP SIGNATURE-----\n"
			if err := linesAsWritten([]byte(armored)); err == nil || !strings.Contains(err.Error(), "malformed armor checksum") {
				t.Fatalf("linesAsWritten(%q) = %v, want malformed armor checksum", badSum, err)
			}
		}
	})

	t.Run("jsonInt64 rejects leading plus and resets on null or empty", func(t *testing.T) {
		var j jsonInt64
		if err := json.Unmarshal([]byte(`"+42"`), &j); err == nil {
			t.Fatal("jsonInt64(\"+42\") = nil, want error")
		}
		j = jsonInt64{Value: 99, Set: true}
		if err := json.Unmarshal([]byte(`null`), &j); err != nil || j.Set || j.Value != 0 {
			t.Fatalf("jsonInt64(null) = (%+v, %v), want zero unset", j, err)
		}
		j = jsonInt64{Value: 99, Set: true}
		if err := json.Unmarshal([]byte(`""`), &j); err != nil || j.Set || j.Value != 0 {
			t.Fatalf("jsonInt64(\"\") = (%+v, %v), want zero unset", j, err)
		}
	})

	t.Run("SigstoreBundle.hasSignedTimeMaterial rejects whitespace-only cert rawBytes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			vm   string
		}{
			{"certificate", `{"certificate":{"rawBytes":" \n\t "}}`},
			{"x509CertificateChain", `{"x509CertificateChain":{"certificates":[{"rawBytes":" \n\t "}]}}`},
		} {
			b := SigstoreBundle{JSON: []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":` + tc.vm + `,"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AAAA"}]}}`)}
			if _, err := b.hasSignedTimeMaterial(); err == nil || !strings.Contains(err.Error(), "no leaf certificate") {
				t.Fatalf("hasSignedTimeMaterial(%s whitespace rawBytes) = %v, want no leaf certificate error", tc.name, err)
			}
		}
	})

	t.Run("tag with gpgsig header and two trailing in-body signatures computes exact stripped spans", func(t *testing.T) {
		hdrPrefix := "object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\ntagger A <a@b> 0 +0000\n"
		gpgsigHdr := "gpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n"
		body := "\nrelease notes\n"
		sig1 := "-----BEGIN PGP SIGNATURE-----\n\nBBBB\n=AAAA\n-----END PGP SIGNATURE-----\n"
		sig2 := "-----BEGIN SSH SIGNATURE-----\nCCCC\n-----END SSH SIGNATURE-----\n"
		raw := []byte(hdrPrefix + gpgsigHdr + body + sig1 + sig2)

		cands, err := splitCandidateSignatures(Object{Kind: Tag, Format: SHA1, Raw: raw})
		if err != nil {
			t.Fatalf("splitCandidateSignatures: %v", err)
		}
		if len(cands) != 3 {
			t.Fatalf("got %d candidates, want 3 (base+sig1, base+sig2, base+sig1+sig2)", len(cands))
		}
		wantNoHdr := hdrPrefix + body
		if string(cands[0].payload) != wantNoHdr || string(cands[0].sig) != sig1 {
			t.Fatalf("cand[0] = (%q, %q), want (%q, %q)", cands[0].payload, cands[0].sig, wantNoHdr, sig1)
		}
		if string(cands[1].payload) != wantNoHdr || string(cands[1].sig) != sig2 {
			t.Fatalf("cand[1] = (%q, %q), want (%q, %q)", cands[1].payload, cands[1].sig, wantNoHdr, sig2)
		}
		if string(cands[2].payload) != wantNoHdr+sig1 || string(cands[2].sig) != sig2 {
			t.Fatalf("cand[2] = (%q, %q), want (%q, %q)", cands[2].payload, cands[2].sig, wantNoHdr+sig1, sig2)
		}
	})

	t.Run("RFC 3161 token with SHA-1 SigningCertificate v1 only fails closed", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		tsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tsaEKUVal := mustMarshalASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		tsaTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(11),
			Subject:      pkix.Name{CommonName: "sha1-scv1-tsa"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{
				Id:       oidExtKeyUsage(),
				Critical: true,
				Value:    tsaEKUVal,
			}},
		}
		tsaDER, _ := x509.CreateCertificate(rand.Reader, tsaTmpl, tsaTmpl, &tsaKey.PublicKey, tsaKey)
		tsaCert, _ := x509.ParseCertificate(tsaDER)

		sha256Alg := pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256(), Parameters: asn1.NullRawValue}
		imprint := sha256.Sum256([]byte("sig"))
		tstBytes := mustMarshalASN1(t, struct {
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
			GenTime:        now,
		})
		tstOctet := mustMarshalASN1(t, tstBytes)
		tstDigest := sha256.Sum256(tstBytes)
		a1 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrContentType(), oidTSTInfo()))
		a2 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrMsgDigest(), tstDigest[:]))
		// Attach RFC 2634 SigningCertificate v1 (1.2.840.113549.1.9.16.2.12) without SigningCertificateV2.
		scV1Val := struct {
			Certs []struct {
				CertHash []byte
			}
		}{Certs: []struct{ CertHash []byte }{{CertHash: bytes.Repeat([]byte{0x11}, 20)}}}
		a3 := mustMarshalASN1(t, makeCMSAttribute(t, oidAttrSigningCertV1(), scV1Val))
		attrs := append(append(a1, a2...), a3...)
		setDER := mustMarshalASN1(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrs})
		saSum := sha256.Sum256(setDER)
		sigBytes, _ := ecdsa.SignASN1(rand.Reader, tsaKey, saSum[:])
		sidDER := mustMarshalASN1(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: tsaCert.RawIssuer}, SerialNumber: tsaCert.SerialNumber})
		tokenDER := encodeSignedDataDER(t, &cmsSignedData{
			Version:          3,
			DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mustMarshalASN1(t, sha256Alg)},
			EncapContentInfo: cmsEncapsulatedContentInfo{
				EContentType: oidTSTInfo(),
				EContent:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: tstOctet},
			},
			Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: tsaCert.Raw},
			SignerInfos: []cmsSignerInfo{{
				Version:            1,
				SID:                asn1.RawValue{FullBytes: sidDER},
				DigestAlgorithm:    sha256Alg,
				SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrs},
				SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256()},
				Signature:          sigBytes,
			}},
		})
		tsr := mustMarshalASN1(t, rfc3161TimeStampResp{
			Status:         rfc3161PKIStatusInfo{Status: 0},
			TimeStampToken: asn1.RawValue{FullBytes: tokenDER},
		})
		if _, err := verifyRFC3161Timestamp(tsr, []byte("sig"), &timestampAuthority{Root: tsaCert, Leaf: tsaCert}, nil); err == nil || !strings.Contains(err.Error(), "SHA-1 SigningCertificate") {
			t.Fatalf("verifyRFC3161Timestamp(SHA-1 SigningCertificate v1) = %v, want SHA-1 SigningCertificate error", err)
		}
	})

	t.Run("constant error sentinels support equality and errors.Is", func(t *testing.T) {
		for _, err := range []error{ErrSignatureKind, ErrIdentityMismatch, ErrUnpinnedKey} {
			if err.Error() == "" {
				t.Fatalf("empty sentinel %T", err)
			}
			if !errors.Is(err, err) {
				t.Fatalf("errors.Is(%v) failed", err)
			}
		}
	})
}
