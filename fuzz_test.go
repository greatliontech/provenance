package provenance

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

func FuzzSplitSignatureAndCandidates(f *testing.F) {
	seeds := []struct {
		mode uint8
		raw  []byte
	}{
		{0, []byte("tree 0123456789abcdef0123456789abcdef01234567\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nmsg\n")},
		{2, []byte("tree 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\ngpgsig-sha256 -----BEGIN SIGNED MESSAGE-----\n AAAA\n -----END SIGNED MESSAGE-----\n\nmsg\n")},
		{0, []byte("tree 0123456789abcdef0123456789abcdef01234567\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n -----BEGIN PGP SIGNATURE-----\n BBBB\n -----END PGP SIGNATURE-----\n\nmsg\n")},
		{1, []byte("object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\ntagger A <a@b> 0 +0000\n\nmsg\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n=BBBB\n-----END PGP SIGNATURE-----\n")},
		{1, []byte("object 0123456789abcdef0123456789abcdef01234567\ngpgsig -----BEGIN PGP SIGNATURE-----\n AAAA\n -----END PGP SIGNATURE-----\ngpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n BBBB\n -----END SSH SIGNATURE-----\ngpgsig -----BEGIN SIGNED MESSAGE-----\n CCCC\n -----END SIGNED MESSAGE-----\n\nbody\n-----BEGIN PGP SIGNATURE-----\n\nBBBB\n-----END PGP SIGNATURE-----\n-----BEGIN SSH SIGNATURE-----\nCCCC\n-----END SSH SIGNATURE-----\n")},
		{0, []byte("gpgsig \n\n")},
		{1, []byte("-----END PGP SIGNATURE-----")},
	}
	for _, path := range []string{
		"testdata/gitsign-fixture-commit.txt",
		"testdata/openpgp-fixture-tag.txt",
		"testdata/ssh-fixture-commit.txt",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			f.Fatalf("read seed %s: %v", path, err)
		}
		var mode uint8
		if strings.Contains(path, "-tag.") {
			mode = 1
		}
		seeds = append(seeds, struct {
			mode uint8
			raw  []byte
		}{mode, raw})
	}
	for _, s := range seeds {
		f.Add(s.mode, s.raw)
	}
	f.Fuzz(func(t *testing.T, mode uint8, raw []byte) {
		if len(raw) > 64<<10 {
			return
		}
		k := Commit
		if mode&1 != 0 {
			k = Tag
		}
		fmtKind := SHA1
		if mode&2 != 0 {
			fmtKind = SHA256
		}
		orig := append([]byte(nil), raw...)
		obj := Object{Kind: k, Format: fmtKind, Raw: raw}

		_, sig, splitErr := splitSignature(obj)
		cands, candErr := splitCandidateSignatures(obj)
		if splitErr != nil && candErr == nil {
			t.Fatalf("splitCandidateSignatures succeeded after splitSignature failed (%v): %d cands", splitErr, len(cands))
		}
		if candErr == nil {
			if len(cands) == 0 {
				t.Fatal("splitCandidateSignatures returned empty slice with nil error")
			}
			for i, c := range cands {
				if len(c.sig) == 0 {
					t.Fatalf("splitCandidateSignatures cand[%d] has empty signature", i)
				}
			}
		}
		if splitErr == nil {
			_, _ = sigstoreSignature(sig)
			if gotKind, kerr := SignatureKindOf(obj); kerr == nil {
				switch gotKind {
				case Sigstore, OpenPGP, SSH:
				default:
					t.Fatalf("SignatureKindOf returned unexpected kind %q", gotKind)
				}
			}
		}
		_, _ = HasEmbeddedRekor(obj)
		if stripped, err := removeSignatureHeaders(raw); err == nil && len(stripped) > len(raw) {
			t.Fatalf("removeSignatureHeaders grew buffer: %d > %d", len(stripped), len(raw))
		}
		if !bytes.Equal(raw, orig) {
			t.Fatal("object splitting mutated caller input buffer")
		}
	})
}

func FuzzParseTrustedRoot(f *testing.F) {
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.2"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	for _, path := range []string{
		"testdata/cosign-fixture-trusted-root.json",
		"testdata/gitsign-fixture-trusted-root.json",
		"testdata/malformed-trusted-root.json",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			f.Fatalf("read seed %s: %v", path, err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128<<10 {
			return
		}
		tr, err := ParseTrustedRoot(data)
		if err != nil {
			return
		}
		sum := sha256.Sum256(data)
		wantDigest := "sha256:" + hex.EncodeToString(sum[:])
		if !tr.valid() || tr.Digest() != wantDigest {
			t.Fatalf("ParseTrustedRoot digest = %q (valid=%v), want %q", tr.Digest(), tr.valid(), wantDigest)
		}
	})
}

func FuzzDecodeTransparencyLogEntryProto(f *testing.F) {
	valid := encodeTransparencyLogEntryProto(&rekorLogEntry{
		LogIndex:             42,
		LogID:                bytes.Repeat([]byte{0xab}, 32),
		Kind:                 "hashedrekord",
		Version:              "0.0.1",
		IntegratedTime:       1700000000,
		SignedEntryTimestamp: []byte{1, 2, 3, 4},
		InclusionProof: &rekorInclusionProof{
			LogIndex:   42,
			RootHash:   bytes.Repeat([]byte{0xcd}, 32),
			TreeSize:   100,
			Hashes:     [][]byte{bytes.Repeat([]byte{0xef}, 32)},
			Checkpoint: "rekor.sigstore.dev - 123\n100\nAAAA\n\n— rekor.sigstore.dev AAAA\n",
		},
		CanonicalizedBody: []byte(`{"apiVersion":"0.0.1"}`),
	})
	f.Add(valid)
	f.Add([]byte{})
	f.Add(append([]byte{(1 << 3) | 1}, make([]byte, 8)...))
	f.Add(append([]byte{(2 << 3) | 5}, make([]byte, 4)...))
	f.Add(append(binary.AppendUvarint(nil, (99<<3)|0), 1))
	f.Add(binary.AppendUvarint(nil, (99<<3)|0))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		entry, err := decodeTransparencyLogEntryProto(data)
		if err != nil {
			return
		}
		if entry == nil {
			t.Fatal("decodeTransparencyLogEntryProto returned nil entry with nil error")
		}
		if entry.InclusionProof != nil && len(entry.InclusionProof.Hashes) > maxMerkleProofHashes {
			t.Fatalf("inclusion proof hashes exceeded cap: %d > %d", len(entry.InclusionProof.Hashes), maxMerkleProofHashes)
		}
		reencoded := encodeTransparencyLogEntryProto(entry)
		entry2, err := decodeTransparencyLogEntryProto(reencoded)
		if err != nil {
			t.Fatalf("round-trip decode failed: %v", err)
		}
		if entry.LogIndex != entry2.LogIndex ||
			entry.IntegratedTime != entry2.IntegratedTime ||
			entry.Kind != entry2.Kind ||
			entry.Version != entry2.Version ||
			!bytes.Equal(entry.LogID, entry2.LogID) ||
			!bytes.Equal(entry.SignedEntryTimestamp, entry2.SignedEntryTimestamp) ||
			!bytes.Equal(entry.CanonicalizedBody, entry2.CanonicalizedBody) {
			t.Fatalf("round-trip field mismatch:\nfirst:  %+v\nsecond: %+v", entry, entry2)
		}
		if reencoded2 := encodeTransparencyLogEntryProto(entry2); !bytes.Equal(reencoded, reencoded2) {
			t.Fatalf("re-encoding not idempotent:\nfirst:  %x\nsecond: %x", reencoded, reencoded2)
		}
	})
}

func FuzzParseSignedDataAndRFC3161(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})

	// Load the fixed read-only TSA root and seed real CMS, TimeStampResp, and TSTInfo blobs from testdata.
	rawTR, err := os.ReadFile("testdata/cosign-fixture-trusted-root.json")
	if err != nil {
		f.Fatalf("read trusted root seed: %v", err)
	}
	tr, err := ParseTrustedRoot(rawTR)
	if err != nil || len(tr.timestampAuthorities) == 0 {
		f.Fatalf("parse trusted root TSA seed: err=%v count=%d", err, len(tr.timestampAuthorities))
	}
	tsa := tr.timestampAuthorities[0]

	commitRaw, err := os.ReadFile("testdata/gitsign-fixture-commit.txt")
	if err != nil {
		f.Fatalf("read gitsign fixture: %v", err)
	}
	_, sig, err := splitSignature(Object{Kind: Commit, Format: SHA1, Raw: commitRaw})
	if err != nil {
		f.Fatalf("split gitsign fixture: %v", err)
	}
	der, err := sigstoreSignature(sig)
	if err != nil {
		f.Fatalf("decode gitsign signature: %v", err)
	}
	f.Add(der)

	bundleRaw, err := os.ReadFile("testdata/cosign-fixture-v2-bundle.json")
	if err != nil {
		f.Fatalf("read v2 bundle fixture: %v", err)
	}
	sb, err := parseBundleJSON(bundleRaw)
	if err != nil || sb.VerificationMaterial == nil || sb.VerificationMaterial.TimestampVerificationData == nil {
		f.Fatalf("parse v2 bundle TSA seed: %v", err)
	}
	for _, ts := range sb.VerificationMaterial.TimestampVerificationData.Rfc3161Timestamps {
		rawTSR, err := base64.StdEncoding.DecodeString(ts.SignedTimestamp)
		if err != nil {
			f.Fatalf("decode RFC3161 seed: %v", err)
		}
		f.Add(rawTSR)
		var resp rfc3161TimeStampResp
		if _, err := asn1.Unmarshal(rawTSR, &resp); err != nil {
			f.Fatalf("unmarshal TimeStampResp seed: %v", err)
		}
		f.Add(resp.TimeStampToken.FullBytes)
		sd, err := parseSignedData(resp.TimeStampToken.FullBytes)
		if err != nil {
			f.Fatalf("parse TimeStampToken SignedData seed: %v", err)
		}
		var tstBytes []byte
		if _, err := asn1.Unmarshal(sd.EncapContentInfo.EContent.Bytes, &tstBytes); err != nil {
			f.Fatalf("unmarshal TSTInfo seed: %v", err)
		}
		f.Add(tstBytes)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		if sd, err := parseSignedData(data); err == nil {
			certs, _ := sd.x509Certificates()
			for i := range sd.SignerInfos {
				si := &sd.SignerInfos[i]
				signer, _ := si.findCertificate(certs)
				_, attrs, _ := si.marshaledSignedAttrs()
				if signer != nil {
					_, _ = verifyESSCertIDv2Presence(attrs, signer)
				}
				_, _ = entryFromAttrs(si.UnsignedAttrs)
			}
		}
		_, _ = parseCMS(data)
		if tst, err := parseTSTInfo(data); err == nil {
			if tst.GenTime.IsZero() || len(tst.HashedMessage) == 0 || tst.HashAlgorithm == 0 {
				t.Fatalf("parseTSTInfo returned incomplete TSTInfo: %+v", tst)
			}
		}
		_, _ = verifyRFC3161Timestamp(data, []byte("sig"), tsa, nil)
	})
}

func FuzzParsePinnedKeyAndSignatures(f *testing.F) {
	// Derive deterministic PKIX PEM seeds from the tracked trusted-root fixture.
	rawTR, err := os.ReadFile("testdata/cosign-fixture-trusted-root.json")
	if err != nil {
		f.Fatalf("read trusted root seed: %v", err)
	}
	tr, err := ParseTrustedRoot(rawTR)
	if err != nil || len(tr.rekorLogs) == 0 {
		f.Fatalf("parse trusted root seed: err=%v logs=%d", err, len(tr.rekorLogs))
	}
	for _, k := range slices.Sorted(maps.Keys(tr.rekorLogs)) {
		spki, err := x509.MarshalPKIXPublicKey(tr.rekorLogs[k].PublicKey)
		if err != nil {
			f.Fatalf("marshal SPKI for %x: %v", k, err)
		}
		pkixPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
		f.Add(pkixPEM, []byte("payload"))
	}

	f.Add("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example.com\n", []byte("payload"))
	f.Add("-----END PGP SIGNATURE-----", []byte{0x89, 0x02, 0x04, 0x00})
	f.Add("-----BEGIN PGP SIGNATURE-----\n\nAAAA\n=AA==\n-----END PGP SIGNATURE-----\n", []byte{0xc2, 0x01, 0x04})

	var fixtureKeys []PinnedKey
	for _, spec := range []struct {
		kind SignatureKind
		path string
	}{
		{SSH, "testdata/ssh-fixture-key.pub"},
		{SSH, "testdata/ssh-fixture-rsa-key.pub"},
		{OpenPGP, "testdata/openpgp-fixture-key.asc"},
		{OpenPGP, "testdata/openpgp-fixture-subkey-key.asc"},
	} {
		raw, err := os.ReadFile(spec.path)
		if err != nil {
			f.Fatalf("read key fixture %s: %v", spec.path, err)
		}
		f.Add(string(raw), raw)
		pk, err := ParsePinnedKey(spec.kind, string(raw))
		if err != nil {
			f.Fatalf("parse key fixture %s: %v", spec.path, err)
		}
		fixtureKeys = append(fixtureKeys, pk)
	}
	for _, sigPath := range []string{
		"testdata/ssh-fixture-tag.txt",
		"testdata/openpgp-fixture-tag.txt",
	} {
		raw, err := os.ReadFile(sigPath)
		if err != nil {
			f.Fatalf("read sig fixture %s: %v", sigPath, err)
		}
		payload, sig, err := splitSignature(Object{Kind: Tag, Format: SHA1, Raw: raw})
		if err != nil {
			f.Fatalf("split sig fixture %s: %v", sigPath, err)
		}
		f.Add(string(sig), payload)
	}

	f.Fuzz(func(t *testing.T, text string, rawBytes []byte) {
		if len(text) > 64<<10 || len(rawBytes) > 64<<10 {
			return
		}
		data := []byte(text)
		_ = linesAsWritten(data)
		_ = oneArmoredBlock(data, "PGP SIGNATURE", "signature")
		_, _, _, _ = packetExtent(rawBytes)
		_, _ = readPackets(rawBytes, false)
		_, _ = readPackets(rawBytes, true)

		var keys []PinnedKey
		for _, kind := range []SignatureKind{SSH, OpenPGP, PKIX} {
			pk, err := ParsePinnedKey(kind, text)
			if err != nil {
				continue
			}
			if !pk.valid() || pk.Fingerprint() == "" || pk.Kind() != kind {
				t.Fatalf("ParsePinnedKey(%q) returned invalid key: valid=%v kind=%q fp=%q", kind, pk.valid(), pk.Kind(), pk.Fingerprint())
			}
			keys = append(keys, pk)
		}
		useKeys := keys
		if len(useKeys) == 0 {
			useKeys = fixtureKeys
		}
		if len(useKeys) > 0 {
			_, _ = verifySSH(rawBytes, data, useKeys)
			_, _ = verifyOpenPGP(rawBytes, data, useKeys)
		}
	})
}

func FuzzParseSCTList(f *testing.F) {
	f.Add([]byte{}, []byte{})
	f.Add([]byte{0x00, 0x04, 0x00, 0x02, 0x00, 0x00}, []byte{0x30, 0x00})

	// Seed real embedded SCT extension bytes and real Fulcio leaf TBSCertificate from testdata.
	commitRaw, err := os.ReadFile("testdata/gitsign-fixture-commit.txt")
	if err != nil {
		f.Fatalf("read gitsign fixture: %v", err)
	}
	_, sig, err := splitSignature(Object{Kind: Commit, Format: SHA1, Raw: commitRaw})
	if err != nil {
		f.Fatalf("split gitsign fixture: %v", err)
	}
	der, err := sigstoreSignature(sig)
	if err != nil {
		f.Fatalf("decode gitsign signature: %v", err)
	}
	sd, err := parseSignedData(der)
	if err != nil {
		f.Fatalf("parse gitsign SignedData: %v", err)
	}
	certs, err := sd.x509Certificates()
	if err != nil || len(certs) == 0 {
		f.Fatalf("extract gitsign certs: err=%v count=%d", err, len(certs))
	}
	leaf := certs[0]
	var sctExt []byte
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidExtensionCTSCT()) {
			if _, err := asn1.Unmarshal(ext.Value, &sctExt); err != nil {
				f.Fatalf("unmarshal SCT extension: %v", err)
			}
		}
	}
	if len(sctExt) == 0 {
		f.Fatal("gitsign fixture leaf lacks embedded SCT extension")
	}
	f.Add(sctExt, leaf.RawTBSCertificate)

	issuerSPKI := []byte{0x30, 0x00}
	overrideIssuer := []byte{0x30, 0x00}
	f.Fuzz(func(t *testing.T, sctBytes, tbsBytes []byte) {
		if len(sctBytes) > 32<<10 || len(tbsBytes) > 32<<10 {
			return
		}
		if scts, err := parseTLSSerializedSCTList(sctBytes); err == nil {
			if len(scts) == 0 {
				t.Fatal("parseTLSSerializedSCTList returned empty slice with nil error")
			}
			for _, sct := range scts {
				if _, err := serializeSCTSignatureInput(sct, issuerSPKI, []byte("tbs")); err != nil {
					t.Fatalf("serializeSCTSignatureInput failed on parsed SCT: %v", err)
				}
			}
		}
		_, _ = parseOneSCT(sctBytes)
		if stripped, err := buildPrecertTBS(tbsBytes, nil); err == nil {
			// Stripping all SCT extensions must succeed at most once: a second strip must fail.
			if _, err2 := buildPrecertTBS(stripped, nil); err2 == nil {
				t.Fatal("buildPrecertTBS succeeded twice; SCT extension was not stripped")
			}
		}
		_, _ = buildPrecertTBS(tbsBytes, overrideIssuer)
	})
}

func FuzzCheckpointAndMerkle(f *testing.F) {
	f.Add("rekor.sigstore.dev - 123\n100\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— rekor.sigstore.dev AAAA\n", int64(0), int64(1), bytes.Repeat([]byte{0x11}, 32))
	f.Add("bad\ncheckpoint", int64(-1), int64(0), []byte{})
	for _, path := range []string{
		"testdata/cosign-fixture-bundle.json",
		"testdata/cosign-fixture-v2-bundle.json",
	} {
		bundleRaw, err := os.ReadFile(path)
		if err != nil {
			f.Fatalf("read bundle fixture %s: %v", path, err)
		}
		sb, err := parseBundleJSON(bundleRaw)
		if err != nil || sb.VerificationMaterial == nil {
			f.Fatalf("parse bundle fixture %s: %v", path, err)
		}
		for _, te := range sb.VerificationMaterial.TlogEntries {
			if te.InclusionProof != nil && te.InclusionProof.Checkpoint != nil {
				var proofBytes []byte
				for _, h := range te.InclusionProof.Hashes {
					dec, err := base64.StdEncoding.DecodeString(h)
					if err != nil {
						f.Fatalf("decode inclusion proof hash in %s: %v", path, err)
					}
					proofBytes = append(proofBytes, dec...)
				}
				f.Add(te.InclusionProof.Checkpoint.Envelope, te.InclusionProof.LogIndex.Value, te.InclusionProof.TreeSize.Value, proofBytes)
			}
		}
	}

	rawTR, err := os.ReadFile("testdata/cosign-fixture-trusted-root.json")
	if err != nil {
		f.Fatalf("read trusted root fixture: %v", err)
	}
	tr, err := ParseTrustedRoot(rawTR)
	if err != nil || len(tr.rekorLogs) == 0 {
		f.Fatalf("parse trusted root fixture: err=%v logs=%d", err, len(tr.rekorLogs))
	}
	var pinnedLogs []*transparencyLog
	for _, k := range slices.Sorted(maps.Keys(tr.rekorLogs)) {
		pinnedLogs = append(pinnedLogs, tr.rekorLogs[k])
	}

	f.Fuzz(func(t *testing.T, envelope string, logIdx, treeSize int64, proofConcat []byte) {
		if len(envelope) > 32<<10 || len(proofConcat) > 32<<10 {
			return
		}
		cp, cpErr := parseLogCheckpoint([]byte(envelope))
		if cpErr == nil {
			if cp.Origin == "" || len(cp.Hash) == 0 {
				t.Fatalf("parseLogCheckpoint returned incomplete checkpoint: %+v", cp)
			}
		}
		rootHash := make([]byte, 32)
		if len(proofConcat) >= 32 {
			copy(rootHash, proofConcat[:32])
		}
		for _, tl := range pinnedLogs {
			_ = judgeCheckpoint(envelope, rootHash, treeSize, tl)
			if cpErr == nil {
				_ = judgeCheckpoint(envelope, cp.Hash, treeSize, tl)
			}
		}

		var hashes [][]byte
		for off := 0; off+32 <= len(proofConcat) && len(hashes) < maxMerkleProofHashes; off += 32 {
			hashes = append(hashes, proofConcat[off:off+32])
		}
		var leafHash [32]byte
		if len(envelope) > 0 {
			leafHash = sha256.Sum256([]byte(envelope))
		}
		_ = verifyMerkleInclusion(logIdx, treeSize, leafHash, hashes, rootHash)
	})
}

func FuzzParseBundleAndEnvelope(f *testing.F) {
	const sampleDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"certificate":{"rawBytes":"AAAA"}},"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AAAA"}]}}`), sampleDigest, "AAAA", "cert", `{}`, "")
	f.Add([]byte(`{"critical":{"type":"cosign container image signature","image":{"docker-manifest-digest":"`+sampleDigest+`"}}}`), sampleDigest, "AAAA", "cert", `{"SignedEntryTimestamp":"AAAA","Payload":{"logIndex":1,"integratedTime":1700000000,"logID":"00"}}`, `{"SignedRFC3161Timestamp":"AAAA"}`)
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"tlogEntries":[{"logIndex":"+42"}]}}`), "bad", "", "", "", "")
	for _, path := range []string{
		"testdata/cosign-fixture-bundle.json",
		"testdata/cosign-fixture-v2-bundle.json",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			f.Fatalf("read bundle fixture %s: %v", path, err)
		}
		f.Add(raw, sampleDigest, "AAAA", "", "", "")
	}

	f.Fuzz(func(t *testing.T, raw []byte, digest, sigStr, certStr, rekorBundle, rfcTS string) {
		if len(raw) > 64<<10 || len(digest)+len(sigStr)+len(certStr)+len(rekorBundle)+len(rfcTS) > 16<<10 {
			return
		}
		sb, sbErr := parseBundleJSON(raw)
		_, matErr := (SigstoreBundle{JSON: raw}).hasSignedTimeMaterial()
		if sbErr != nil && matErr == nil {
			t.Fatalf("hasSignedTimeMaterial succeeded after parseBundleJSON failed (%v)", sbErr)
		}
		if sbErr == nil {
			payload, pae, dsseSig, dsseErr := extractDSSEEnvelope(sb)
			if sb.VerificationMaterial != nil {
				leaf, _, leafErr := extractBundleCerts(sb.VerificationMaterial)
				for _, te := range sb.VerificationMaterial.TlogEntries {
					if entry, err := te.toRekorLogEntry(); err == nil && dsseErr == nil && leafErr == nil {
						_ = verifyBundleRekorV1Body(entry, payload, pae, dsseSig, leaf)
					}
				}
			}
			if dsseErr == nil {
				if alg, sum, err := parseDigest(digest); err == nil {
					_ = verifyStatementDigestAndPredicate(payload, alg, sum)
				}
			}
		}
		_, _ = (SimpleSigningEnvelope{
			Payload:          raw,
			Signature:        sigStr,
			Certificate:      certStr,
			RekorBundle:      rekorBundle,
			RFC3161Timestamp: rfcTS,
		}).hasSignedTimeMaterial()
		_, _ = parsePEMCerts(certStr)
		if alg, sum, err := parseDigest(digest); err == nil {
			canon := alg + ":" + hex.EncodeToString(sum)
			if alg2, sum2, err2 := parseDigest(canon); err2 != nil || alg2 != alg || !bytes.Equal(sum2, sum) {
				t.Fatalf("parseDigest canonical round-trip failed for %q -> %q: (%q, %x, %v)", digest, canon, alg2, sum2, err2)
			}
			_ = verifySimpleSigningPayloadDigest(raw, alg, sum)
		}
	})
}

func FuzzIdentityValidateAndExtensions(f *testing.F) {
	// Build a valid DER OtherName SAN carrying oidFulcioOtherName() as a seed.
	otherNameBody, err := asn1.Marshal(struct {
		TypeID asn1.ObjectIdentifier
		Value  string `asn1:"explicit,tag:0,utf8"`
	}{
		TypeID: oidFulcioOtherName(),
		Value:  "https://github.com/org/repo/.github/workflows/ci.yml@refs/heads/main",
	})
	if err != nil {
		f.Fatalf("marshal OtherName seed: %v", err)
	}
	var otherNameSeq asn1.RawValue
	if _, err := asn1.Unmarshal(otherNameBody, &otherNameSeq); err != nil {
		f.Fatalf("unmarshal OtherName sequence seed: %v", err)
	}
	sanDER, err := asn1.Marshal([]asn1.RawValue{{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      otherNameSeq.Bytes,
	}})
	if err != nil {
		f.Fatalf("marshal SAN seed: %v", err)
	}
	v2DER, err := asn1.MarshalWithParams("https://accounts.google.com", "utf8")
	if err != nil {
		f.Fatalf("marshal V2 issuer seed: %v", err)
	}

	f.Add(uint8(0), "https://accounts.google.com", uint8(0), "alice@example.com", v2DER, []byte("https://accounts.google.com"), sanDER)
	f.Add(uint8(1), `^https://token\.actions\.githubusercontent\.com$`, uint8(1), `^https://github\.com/org/.*$`, v2DER, []byte("https://other"), sanDER)
	f.Add(uint8(2), "https://*.example.com", uint8(2), "*@example.com", []byte{0x0c, 0x05, 'h', 'e', 'l', 'l', 'o'}, []byte("hello"), []byte{0x30, 0x00})
	f.Add(uint8(3), "https://issuer", uint8(4), `\Q(foo)\E`, []byte{}, []byte("raw-v1"), []byte{0x30, 0x02, 0xa0, 0x00})
	f.Add(uint8(5), "https://*.example.com", uint8(5), "*@example.com", v2DER, []byte("raw-v1"), []byte{0x30, 0x00})

	f.Fuzz(func(t *testing.T, issMode uint8, issVal string, subMode uint8, subVal string, v2Val, v1Val, sanVal []byte) {
		// Keep regex/glob inputs small and avoid nested {m,n} repetition blowup in Go's regexp/syntax during fuzzing.
		if len(issVal) > 256 || len(subVal) > 256 || len(v2Val) > 4<<10 || len(v1Val) > 4<<10 || len(sanVal) > 4<<10 {
			return
		}
		var id Identity
		multiAxis := false
		switch issMode % 6 {
		case 0:
			id.Issuer = issVal
		case 1:
			if strings.Count(issVal, "{") > 1 {
				return
			}
			id.IssuerRegex = issVal
		case 2:
			id.IssuerGlob = issVal
		case 3:
			id.Issuer = issVal
			id.IssuerGlob = issVal
			multiAxis = issVal != ""
		case 4:
			if strings.Count(issVal, "{") > 1 {
				return
			}
			id.Issuer = issVal
			id.IssuerRegex = issVal
			multiAxis = issVal != ""
		case 5:
			if strings.Count(issVal, "{") > 1 {
				return
			}
			id.IssuerGlob = issVal
			id.IssuerRegex = issVal
			multiAxis = issVal != ""
		}
		switch subMode % 6 {
		case 0:
			id.Subject = subVal
		case 1:
			if strings.Count(subVal, "{") > 1 {
				return
			}
			id.SubjectRegex = subVal
		case 2:
			id.SubjectGlob = subVal
		case 3:
			id.Subject = subVal
			id.SubjectGlob = subVal
			multiAxis = multiAxis || subVal != ""
		case 4:
			if strings.Count(subVal, "{") > 1 {
				return
			}
			id.Subject = subVal
			id.SubjectRegex = subVal
			multiAxis = multiAxis || subVal != ""
		case 5:
			if strings.Count(subVal, "{") > 1 {
				return
			}
			id.SubjectGlob = subVal
			id.SubjectRegex = subVal
			multiAxis = multiAxis || subVal != ""
		}
		cid, err := id.compile()
		if multiAxis && err == nil {
			t.Fatalf("Identity with multiple matchers on one axis compiled without error: %+v", id)
		}
		if err == nil {
			if issMode%6 == 0 && subMode%6 == 0 {
				gotSub, gotIss, mErr := cid.matchExtracted(issVal, []string{subVal})
				if mErr != nil || gotSub != subVal || gotIss != issVal {
					t.Fatalf("exact match failed for (%q, %q): got (%q, %q, %v)", issVal, subVal, gotSub, gotIss, mErr)
				}
				if _, _, mErr := cid.matchExtracted(issVal+"x", []string{subVal}); !errors.Is(mErr, ErrIdentityMismatch) {
					t.Fatalf("exact non-matching issuer = %v, want ErrIdentityMismatch", mErr)
				}
			} else {
				gotSub, gotIss, mErr := cid.matchExtracted(issVal, []string{subVal})
				if mErr == nil && (gotSub == "" || gotIss == "") {
					t.Fatalf("matchExtracted succeeded with empty identity: (%q, %q)", gotSub, gotIss)
				}
			}
		}

		// Exercise V2-only, V1-only, and V2+V1 issuer extension combinations separately.
		v2Only := []pkix.Extension{{Id: oidFulcioIssuerV2(), Value: v2Val}}
		v1Only := []pkix.Extension{{Id: oidFulcioIssuerV1(), Value: v1Val}}
		both := []pkix.Extension{
			{Id: oidFulcioIssuerV2(), Value: v2Val},
			{Id: oidFulcioIssuerV1(), Value: v1Val},
		}
		gotV2, errV2 := parseFulcioIssuer(v2Only)
		gotV1, errV1 := parseFulcioIssuer(v1Only)
		gotBoth, errBoth := parseFulcioIssuer(both)
		if errV2 == nil && errV1 == nil && gotV2 != "" && gotV1 != "" {
			if gotV2 == gotV1 {
				if errBoth != nil || gotBoth != gotV2 {
					t.Fatalf("matching V1/V2 (%q) failed: (%q, %v)", gotV2, gotBoth, errBoth)
				}
			} else if errBoth == nil {
				t.Fatalf("conflicting V2=%q and V1=%q accepted as %q", gotV2, gotV1, gotBoth)
			}
		}

		oidSAN := asn1.ObjectIdentifier{2, 5, 29, 17}
		sanExts := []pkix.Extension{{Id: oidSAN, Critical: true, Value: sanVal}}
		_, _ = unmarshalOtherNameSANs(sanExts)
		leaf := &x509.Certificate{
			Extensions:                  sanExts,
			UnhandledCriticalExtensions: []asn1.ObjectIdentifier{oidSAN},
		}
		_, _ = prepareFulcioLeafForVerify(leaf)
	})
}
