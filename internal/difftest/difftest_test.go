package difftest_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	cms "github.com/github/smimesign/ietf-cms"
	"github.com/go-openapi/strfmt"
	"github.com/go-openapi/swag/conv"
	"github.com/greatliontech/provenance"
	"github.com/greatliontech/provenance/internal/jcs"
	"github.com/greatliontech/provenance/provtest"
	gitsign "github.com/sigstore/gitsign/pkg/git"
	commonv1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	rekornote "github.com/sigstore/rekor-tiles/v2/pkg/note"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/types"
	_ "github.com/sigstore/rekor/pkg/types/hashedrekord/v0.0.1"
	rekorutil "github.com/sigstore/rekor/pkg/util"
	sigbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/payload"
	"github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"
	"pgregory.net/rapid"
)

func TestMain(m *testing.M) {
	flag.Parse()
	if f := flag.Lookup("rapid.seed"); f != nil && f.Value.String() == "0" {
		if err := flag.Set("rapid.seed", "1"); err != nil {
			panic(err)
		}
	}
	if flag.Lookup("rapid.nofailfile") != nil {
		if err := flag.Set("rapid.nofailfile", "true"); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}

// TestDifferentialJCSProperty pits our pure-Go RFC 8785 canonicalizer
// directly against cyberphone/json-canonicalization across arbitrary
// nested JSON trees, supplementary-plane/BMP strings, control escapes,
// and IEEE-754 float64 edge cases.
func TestDifferentialJCSProperty(t *testing.T) {
	drawKey := rapid.OneOf(
		rapid.StringMatching(`[A-Za-z0-9_]{0,12}`),
		rapid.SampledFrom([]string{
			"", "\u0000", "\b", "\t", "\n", "\f", "\r", "\u001f",
			"\u007f", "\u0080", "\u00f6", "\u20ac", "\ue000", "\ufb33",
			"\U0001f600", "\U0010ffff", `<script>&"'/\`,
		}),
	)
	drawFloat := rapid.OneOf(
		rapid.SampledFrom([]float64{
			0, -0.0, 1, -1, 0.5, -0.5,
			1e-6, 1e-7, -1e-7, 1e20, 1e21, -1e21,
			float64((int64(1) << 53) - 1), float64(int64(1) << 53),
			math.SmallestNonzeroFloat64, -math.SmallestNonzeroFloat64,
			math.MaxFloat64, -math.MaxFloat64,
			333333333.33333329, 4.50, 0.002,
		}),
		rapid.Float64(),
	)
	var drawJSON func(rt *rapid.T, depth int) string
	drawJSON = func(rt *rapid.T, depth int) string {
		minKind, maxKind := 0, 5
		if depth == 0 {
			// cyberphone/json-canonicalization implements JCS draft-02, which
			// parses top-level arrays/objects only while allowing all 6 JSON
			// value kinds inside them.
			minKind = 4
		} else if depth >= 3 {
			maxKind = 3
		}
		switch rapid.IntRange(minKind, maxKind).Draw(rt, "kind") {
		case 0:
			return "null"
		case 1:
			if rapid.Bool().Draw(rt, "b") {
				return "true"
			}
			return "false"
		case 2:
			f := drawFloat.Draw(rt, "f")
			if math.IsNaN(f) || math.IsInf(f, 0) {
				f = 0
			}
			if rapid.Bool().Draw(rt, "sci") {
				return fmt.Sprintf(" %.17e ", f)
			}
			return fmt.Sprintf(" %g ", f)
		case 3:
			s := drawKey.Draw(rt, "s")
			b, _ := json.Marshal(s)
			return string(b)
		case 4:
			n := rapid.IntRange(0, 5).Draw(rt, "alen")
			parts := make([]string, n)
			for i := range n {
				parts[i] = drawJSON(rt, depth+1)
			}
			return "[" + strings.Join(parts, " , ") + "]"
		default:
			n := rapid.IntRange(0, 6).Draw(rt, "olen")
			seen := make(map[string]bool, n)
			var parts []string
			for range n {
				k := drawKey.Draw(rt, "k")
				if seen[k] {
					continue
				}
				seen[k] = true
				kb, _ := json.Marshal(k)
				parts = append(parts, string(kb)+" : "+drawJSON(rt, depth+1))
			}
			return "{\n" + strings.Join(parts, ",\n") + "\n}"
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		raw := []byte(drawJSON(rt, 0))
		want, wantErr := jsoncanonicalizer.Transform(raw)
		got, gotErr := jcs.Canonicalize(raw)
		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("error disagreement on %s:\nupstream err = %v\nours err     = %v", raw, wantErr, gotErr)
		}
		if wantErr == nil && !bytes.Equal(want, got) {
			t.Fatalf("JCS output divergence on %s:\nupstream = %s\nours     = %s", raw, want, got)
		}
	})
}

func virtualSigstoreRootBytes(t testing.TB, vs *ca.VirtualSigstore) []byte {
	t.Helper()
	fixIDs := func(src map[string]*root.TransparencyLog) map[string]*root.TransparencyLog {
		out := make(map[string]*root.TransparencyLog, len(src))
		for hexID, l := range src {
			id, err := hex.DecodeString(hexID)
			if err != nil {
				t.Fatalf("decode log id %q: %v", hexID, err)
			}
			cp := *l
			cp.ID = id
			out[hexID] = &cp
		}
		return out
	}
	tr, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		vs.FulcioCertificateAuthorities(),
		fixIDs(vs.CTLogs()),
		vs.TimestampingAuthorities(),
		fixIDs(vs.RekorLogs()),
	)
	if err != nil {
		t.Fatalf("root.NewTrustedRoot: %v", err)
	}
	b, err := tr.MarshalJSON()
	if err != nil {
		t.Fatalf("TrustedRoot.MarshalJSON: %v", err)
	}
	return b
}

// TestDifferentialGitCMSAndGitsignProperty tests bidirectional compatibility
// between upstream VirtualSigstore + smimesign + gitsign and provenance + provtest.
func TestDifferentialGitCMSAndGitsignProperty(t *testing.T) {
	ctx := context.Background()
	for _, alg := range []struct {
		name string
		pkd  commonv1.PublicKeyDetails
	}{
		{"ecdsa-p256", commonv1.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256},
		{"ecdsa-p384", commonv1.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384},
		{"rsa-2048", commonv1.PublicKeyDetails_PKIX_RSA_PKCS1V15_2048_SHA256},
	} {
		t.Run("upstream_to_provenance_"+alg.name, func(t *testing.T) {
			vs, err := ca.NewVirtualSigstoreWithSigningAlg(alg.pkd)
			if err != nil {
				t.Fatalf("NewVirtualSigstoreWithSigningAlg: %v", err)
			}
			tr, err := provenance.ParseTrustedRoot(virtualSigstoreRootBytes(t, vs))
			if err != nil {
				t.Fatalf("ParseTrustedRoot: %v", err)
			}
			const subj = "dev@example.com"
			const iss = "https://accounts.example.com"
			leaf, priv, err := vs.GenerateLeafCert(subj, iss)
			if err != nil {
				t.Fatalf("GenerateLeafCert: %v", err)
			}
			signer := priv.(crypto.Signer)

			rapid.Check(t, func(rt *rapid.T) {
				msg := rapid.StringMatching(`[A-Za-z0-9 .,_-]{1,40}`).Draw(rt, "msg")
				useTag := rapid.Bool().Draw(rt, "useTag")
				format := provenance.SHA1
				if rapid.Bool().Draw(rt, "sha256") {
					format = provenance.SHA256
				}

				if useTag {
					p := []byte("object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\n" +
						"tagger Dev <dev@example.com> 1700000000 +0000\n\n" + msg + "\n")
					der, err := cms.SignDetached(p, []*x509.Certificate{leaf}, signer)
					if err != nil {
						t.Fatalf("cms.SignDetached: %v", err)
					}
					armored := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})
					raw, err := gitsign.JoinTag(&gitsign.TagSig{Payload: p, InBody: armored})
					if err != nil {
						t.Fatalf("JoinTag: %v", err)
					}
					vi, err := provenance.Verify(ctx, provenance.Object{Kind: provenance.Tag, Format: format, Raw: raw}, provenance.Identity{Issuer: iss, Subject: subj}, tr, false)
					if err != nil || vi.Subject != subj || vi.Issuer != iss {
						t.Fatalf("provenance.Verify(upstream tag) = (%+v, %v)", vi, err)
					}
				} else {
					p := []byte("tree 0123456789abcdef0123456789abcdef01234567\n" +
						"author Dev <dev@example.com> 1700000000 +0000\n" +
						"committer Dev <dev@example.com> 1700000000 +0000\n\n" + msg + "\n")
					der, err := cms.SignDetached(p, []*x509.Certificate{leaf}, signer)
					if err != nil {
						t.Fatalf("cms.SignDetached: %v", err)
					}
					armored := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})
					cs := &gitsign.CommitSig{Payload: p}
					if format == provenance.SHA256 {
						cs.GpgsigSha256 = armored
					} else {
						cs.Gpgsig = armored
					}
					raw, err := gitsign.JoinCommit(cs)
					if err != nil {
						t.Fatalf("JoinCommit: %v", err)
					}
					vi, err := provenance.Verify(ctx, provenance.Object{Kind: provenance.Commit, Format: format, Raw: raw}, provenance.Identity{Issuer: iss, Subject: subj}, tr, false)
					if err != nil || vi.Subject != subj || vi.Issuer != iss {
						t.Fatalf("provenance.Verify(upstream commit) = (%+v, %v)", vi, err)
					}
				}
			})
		})
	}

	t.Run("provtest_to_upstream_gitsign_and_smimesign", func(t *testing.T) {
		ps := provtest.New(t)
		upRoot, err := root.NewTrustedRootFromJSON(ps.RootJSON())
		if err != nil {
			t.Fatalf("root.NewTrustedRootFromJSON(provtest): %v", err)
		}
		caAuth := upRoot.FulcioCertificateAuthorities()[0].(*root.FulcioCertificateAuthority)
		roots := x509.NewCertPool()
		roots.AddCert(caAuth.Root)
		inters := x509.NewCertPool()
		for _, ic := range caAuth.Intermediates {
			inters.AddCert(ic)
		}
		leaf, key := ps.Leaf(t, "dev@example.com", "https://accounts.example.com")

		rapid.Check(t, func(rt *rapid.T) {
			msg := rapid.StringMatching(`[A-Za-z0-9 .,_-]{1,40}`).Draw(rt, "msg")
			tagPayload := []byte("object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\n" +
				"tagger Dev <dev@example.com> 1700000000 +0000\n\n" + msg + "\n")
			signedTag := ps.SignedTag(t, leaf, key, tagPayload, provtest.TagOptions{})
			ts, err := gitsign.SplitTag(bytes.NewReader(signedTag))
			if err != nil {
				t.Fatalf("gitsign.SplitTag: %v", err)
			}
			if !bytes.Equal(ts.Payload, tagPayload) {
				t.Fatalf("SplitTag payload mismatch:\ngot  %q\nwant %q", ts.Payload, tagPayload)
			}
			blk, rest := pem.Decode(ts.InBody)
			if blk == nil || len(rest) != 0 {
				t.Fatalf("pem.Decode(InBody) = %v, rest=%q", blk, rest)
			}
			sd, err := cms.ParseSignedData(blk.Bytes)
			if err != nil {
				t.Fatalf("smimesign cms.ParseSignedData: %v", err)
			}
			chains, err := sd.VerifyDetached(ts.Payload, x509.VerifyOptions{
				Roots:         roots,
				Intermediates: inters,
				CurrentTime:   leaf.NotBefore.Add(time.Minute),
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			})
			if err != nil || len(chains) == 0 {
				t.Fatalf("smimesign VerifyDetached(provtest CMS) = (%v, %v)", chains, err)
			}
		})
	})
}

// TestDifferentialHashedRekordCanonicalizationProperty pits provenance.HashedRekordBody
// against upstream rekor's hashedrekord v0.0.1 Canonicalize implementation.
func TestDifferentialHashedRekordCanonicalizationProperty(t *testing.T) {
	ctx := context.Background()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	leaf, priv, err := vs.GenerateLeafCert("dev@example.com", "https://accounts.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ecKey := priv.(*ecdsa.PrivateKey)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

	rapid.Check(t, func(rt *rapid.T) {
		message := rapid.SliceOfN(rapid.Byte(), 1, 256).Draw(rt, "msg")
		sum := sha256.Sum256(message)
		sig, err := ecdsa.SignASN1(rand.Reader, ecKey, sum[:])
		if err != nil {
			t.Fatal(err)
		}

		got, err := provenance.HashedRekordBody(ctx, message, sig, leaf)
		if err != nil {
			t.Fatalf("provenance.HashedRekordBody: %v", err)
		}

		pe := &models.Hashedrekord{
			APIVersion: conv.Pointer("0.0.1"),
			Spec: models.HashedrekordV001Schema{
				Data: &models.HashedrekordV001SchemaData{
					Hash: &models.HashedrekordV001SchemaDataHash{
						Algorithm: conv.Pointer(models.HashedrekordV001SchemaDataHashAlgorithmSha256),
						Value:     conv.Pointer(hex.EncodeToString(sum[:])),
					},
				},
				Signature: &models.HashedrekordV001SchemaSignature{
					Content: strfmt.Base64(sig),
					PublicKey: &models.HashedrekordV001SchemaSignaturePublicKey{
						Content: strfmt.Base64(certPEM),
					},
				},
			},
		}
		entry, err := types.UnmarshalEntry(pe)
		if err != nil {
			t.Fatalf("rekor types.UnmarshalEntry: %v", err)
		}
		want, err := types.CanonicalizeEntry(ctx, entry)
		if err != nil {
			t.Fatalf("rekor types.CanonicalizeEntry: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("HashedRekordBody diverged from upstream Rekor:\ngot  %s\nwant %s", got, want)
		}
	})
}

// TestDifferentialProvtestBundlesAgainstSigstoreGoProperty proves that bundles
// and trusted roots built by provtest verify cleanly under upstream sigstore-go/pkg/verify.
func TestDifferentialProvtestBundlesAgainstSigstoreGoProperty(t *testing.T) {
	ps := provtest.New(t)
	upRoot, err := root.NewTrustedRootFromJSON(ps.RootJSON())
	if err != nil {
		t.Fatalf("NewTrustedRootFromJSON(provtest): %v", err)
	}
	sev, err := verify.NewVerifier(
		upRoot,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
	)
	if err != nil {
		t.Fatalf("verify.NewVerifier: %v", err)
	}

	const subj = "builder@example.com"
	const iss = "https://token.actions.githubusercontent.com"
	certID, err := verify.NewShortCertificateIdentity(iss, "", subj, "")
	if err != nil {
		t.Fatalf("NewShortCertificateIdentity: %v", err)
	}

	rapid.Check(t, func(rt *rapid.T) {
		alg := rapid.SampledFrom([]string{"sha256", "sha384", "sha512"}).Draw(rt, "alg")
		nBytes := 32
		switch alg {
		case "sha384":
			nBytes = 48
		case "sha512":
			nBytes = 64
		}
		rawDigest := rapid.SliceOfN(rapid.Byte(), nBytes, nBytes).Draw(rt, "digest")
		digStr := alg + ":" + hex.EncodeToString(rawDigest)
		noPromise := rapid.Bool().Draw(rt, "noPromise")
		noTimestamp := !noPromise && rapid.Bool().Draw(rt, "noTimestamp")

		pb := ps.Bundle(t, digStr, subj, iss, provtest.BundleOptions{
			NoPromise:   noPromise,
			NoTimestamp: noTimestamp,
		})

		// Verify with provenance.
		vi, err := provenance.VerifyImage(context.Background(), digStr, pb, provenance.Identity{Issuer: iss, Subject: subj}, ps.TrustedRoot())
		if err != nil {
			t.Fatalf("provenance.VerifyImage: %v", err)
		}

		// Verify the exact same JSON bundle with upstream sigstore-go.
		var upBundle sigbundle.Bundle
		if err := upBundle.UnmarshalJSON(pb.JSON); err != nil {
			t.Fatalf("sigstore-go Bundle.UnmarshalJSON: %v", err)
		}
		upRes, err := sev.Verify(&upBundle, verify.NewPolicy(
			verify.WithArtifactDigest(alg, rawDigest),
			verify.WithCertificateIdentity(certID),
		))
		if err != nil {
			t.Fatalf("sigstore-go Verifier.Verify(provtest bundle): %v", err)
		}
		if upRes.Signature == nil || upRes.Signature.Certificate == nil || upRes.Signature.Certificate.SubjectAlternativeName != vi.Subject {
			t.Fatalf("subject disagreement: sigstore-go=%+v provenance=%+v", upRes.Signature, vi)
		}

		// Mismatched digest must fail in BOTH verifiers.
		badDigest := append([]byte(nil), rawDigest...)
		badDigest[0] ^= 0xff
		if _, err := provenance.VerifyImage(context.Background(), alg+":"+hex.EncodeToString(badDigest), pb, provenance.Identity{Issuer: iss, Subject: subj}, ps.TrustedRoot()); err == nil {
			t.Fatal("provenance accepted mismatched digest")
		}
		if _, err := sev.Verify(&upBundle, verify.NewPolicy(
			verify.WithArtifactDigest(alg, badDigest),
			verify.WithCertificateIdentity(certID),
		)); err == nil {
			t.Fatal("sigstore-go accepted mismatched digest")
		}
	})
}

// TestDifferentialCheckpointsAndPKIXCarriers verifies upstream Rekor v1/v2
// checkpoint signers and upstream sigstore PKIX signers against provenance.
func TestDifferentialCheckpointsAndPKIXCarriers(t *testing.T) {
	t.Run("upstream_rekor_v1_and_v2_note_signers_match_provenance_hints", func(t *testing.T) {
		ctx := context.Background()
		ps := provtest.New(t)
		const (
			dig  = "sha256:8d1b7cf2f8a1f2a1e1c4b5d0a2f2e8e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5"
			subj = "dev@example.com"
			iss  = "https://accounts.example.com"
		)
		baseBundle := ps.Bundle(t, dig, subj, iss, provtest.BundleOptions{NoPromise: true})
		var bundleMap map[string]any
		if err := json.Unmarshal(baseBundle.JSON, &bundleMap); err != nil {
			t.Fatal(err)
		}
		vm := bundleMap["verificationMaterial"].(map[string]any)
		entry0 := vm["tlogEntries"].([]any)[0].(map[string]any)
		proof := entry0["inclusionProof"].(map[string]any)
		rootHash, err := base64.StdEncoding.DecodeString(proof["rootHash"].(string))
		if err != nil {
			t.Fatal(err)
		}

		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, edKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		makeLogRoot := func(pub crypto.PublicKey) (*provenance.TrustedRoot, []byte) {
			spki, err := x509.MarshalPKIXPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(spki)
			tr := ps.TrustedRootWithRekorLogs(t, map[string]*provtest.TransparencyLog{
				hex.EncodeToString(sum[:]): {
					BaseURL:             "https://rekor.difftest.invalid",
					ID:                  sum[:],
					ValidityPeriodStart: time.Now().Add(-time.Hour),
					PublicKey:           pub,
				},
			})
			return tr, sum[:]
		}

		for name, signerKey := range map[string]crypto.Signer{
			"ecdsa":   ecKey,
			"ed25519": edKey,
			"rsa":     rsaKey,
		} {
			var sv signature.SignerVerifier
			if _, isEd := signerKey.Public().(ed25519.PublicKey); isEd {
				sv, err = signature.LoadSignerVerifier(signerKey, crypto.Hash(0))
			} else {
				sv, err = signature.LoadSignerVerifier(signerKey, crypto.SHA256)
			}
			if err != nil {
				t.Fatalf("%s LoadSignerVerifier: %v", name, err)
			}

			v1CP, err := rekorutil.CreateAndSignCheckpoint(ctx, "rekor.difftest.invalid", 123, 2, rootHash, sv)
			if err != nil {
				t.Fatalf("%s CreateAndSignCheckpoint: %v", name, err)
			}
			ns, err := rekornote.NewNoteSigner(ctx, "rekor.difftest.invalid", sv)
			if err != nil {
				t.Fatalf("%s rekornote.NewNoteSigner: %v", name, err)
			}
			cpText := string(log.Checkpoint{Origin: "rekor.difftest.invalid", Size: 2, Hash: rootHash}.Marshal())
			v2CP, err := note.Sign(&note.Note{Text: cpText}, ns)
			if err != nil {
				t.Fatalf("%s note.Sign: %v", name, err)
			}

			logRoot, logID := makeLogRoot(signerKey.Public())
			// Same logID mapped to wrong public key (otherEC) to force checkpoint signature check failure:
			wrongRoot := ps.TrustedRootWithRekorLogs(t, map[string]*provtest.TransparencyLog{
				hex.EncodeToString(logID): {
					BaseURL:             "https://rekor.difftest.invalid",
					ID:                  logID,
					ValidityPeriodStart: time.Now().Add(-time.Hour),
					PublicKey:           otherEC.Public(),
				},
			})

			for genName, cpBytes := range map[string][]byte{"v1": v1CP, "v2": v2CP} {
				entry0["logId"] = map[string]any{"keyId": base64.StdEncoding.EncodeToString(logID)}
				proof["checkpoint"] = map[string]any{"envelope": string(cpBytes)}
				mutJSON, err := json.Marshal(bundleMap)
				if err != nil {
					t.Fatal(err)
				}
				carrier := provenance.SigstoreBundle{JSON: mutJSON}
				vi, err := provenance.VerifyImage(ctx, dig, carrier, provenance.Identity{Issuer: iss, Subject: subj}, logRoot)
				if err != nil || vi.Subject != subj {
					t.Fatalf("%s %s upstream checkpoint failed provenance.VerifyImage: (%+v, %v)", name, genName, vi, err)
				}
				if _, err := provenance.VerifyImage(ctx, dig, carrier, provenance.Identity{Issuer: iss, Subject: subj}, wrongRoot); err == nil || !strings.Contains(err.Error(), "pinned log key") {
					t.Fatalf("%s %s upstream checkpoint under wrong key = %v, want pinned-log-key error", name, genName, err)
				}
			}
		}
	})

	t.Run("upstream_cosign_simple_signing_pkix_roundtrip", func(t *testing.T) {
		ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}

		type keyPair struct {
			sv  signature.SignerVerifier
			pin provenance.PinnedKey
		}
		var pairs []keyPair
		for _, priv := range []crypto.Signer{ecPriv, edPriv, rsaPriv} {
			var sv signature.SignerVerifier
			if _, isEd := priv.Public().(ed25519.PublicKey); isEd {
				sv, err = signature.LoadSignerVerifier(priv, crypto.Hash(0))
			} else {
				sv, err = signature.LoadSignerVerifier(priv, crypto.SHA256)
			}
			if err != nil {
				t.Fatal(err)
			}
			spki, err := x509.MarshalPKIXPublicKey(priv.Public())
			if err != nil {
				t.Fatal(err)
			}
			pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
			pk, err := provenance.ParsePinnedKey(provenance.PKIX, pemStr)
			if err != nil {
				t.Fatal(err)
			}
			pairs = append(pairs, keyPair{sv: sv, pin: pk})
		}

		var ring []provenance.PinnedKey
		for _, p := range pairs {
			ring = append(ring, p.pin)
		}

		rapid.Check(t, func(rt *rapid.T) {
			rawHash := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "hash")
			dig := "sha256:" + hex.EncodeToString(rawHash)
			idx := rapid.IntRange(0, len(pairs)-1).Draw(rt, "keyIdx")
			chosen := pairs[idx]

			// Sign using upstream sigstore SimpleSigning payload + SignerVerifier.
			var cosignPayload payload.SimpleContainerImage
			cosignPayload.Critical.Type = payload.CosignSignatureType
			cosignPayload.Critical.Image.DockerManifestDigest = dig
			cosignPayload.Critical.Identity.DockerReference = "ghcr.io/example/img"
			payloadBytes, err := json.Marshal(cosignPayload)
			if err != nil {
				t.Fatal(err)
			}
			sigBytes, err := chosen.sv.SignMessage(bytes.NewReader(payloadBytes))
			if err != nil {
				t.Fatalf("upstream SignMessage: %v", err)
			}
			env := provenance.SimpleSigningEnvelope{
				Payload:   payloadBytes,
				Signature: base64.StdEncoding.EncodeToString(sigBytes),
			}
			vk, err := provenance.VerifyImagePinned(dig, env, ring)
			if err != nil || vk.Fingerprint != chosen.pin.Fingerprint() {
				t.Fatalf("provenance.VerifyImagePinned(upstream cosign payload) = (%+v, %v), want %s", vk, err, chosen.pin.Fingerprint())
			}

			// Also verify provtest PKIX envelope using upstream sigstore Verifier!
			ptKey := provtest.NewPKIXKey(t)
			ptEnv := ptKey.Envelope(t, dig, provtest.PKIXCarrierOptions{})
			ptSig, err := base64.StdEncoding.DecodeString(ptEnv.Signature)
			if err != nil {
				t.Fatal(err)
			}
			blk, _ := pem.Decode([]byte(ptKey.Public()))
			pubKey, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			upVer, err := signature.LoadVerifier(pubKey, crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			if err := upVer.VerifySignature(bytes.NewReader(ptSig), bytes.NewReader(ptEnv.Payload)); err != nil {
				t.Fatalf("upstream VerifySignature(provtest PKIX envelope): %v", err)
			}
		})
	})
}
