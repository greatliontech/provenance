package provenance_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/greatliontech/provenance"
	"github.com/greatliontech/provenance/provtest"
	"pgregory.net/rapid"
)

func TestPolicyValidate(t *testing.T) {
	s := provtest.New(t)
	sshKey := provenance.PinnedSSH(t, provtest.NewSSHKey(t).Public())[0]
	id := provenance.Identity{Issuer: "https://accounts.example.com", Subject: "signer@example.com"}

	valid := []struct {
		name string
		pol  provenance.Policy
	}{
		{"keyless only", provenance.Policy{Identities: []provenance.Identity{id}, TrustedRoot: s.TrustedRoot()}},
		{"pinned only", provenance.Policy{Keys: []provenance.PinnedKey{sshKey}}},
		{"mixed keyless and pinned", provenance.Policy{Identities: []provenance.Identity{id}, TrustedRoot: s.TrustedRoot(), Keys: []provenance.PinnedKey{sshKey}, RequireTransparency: true}},
	}
	for _, tc := range valid {
		t.Run("valid "+tc.name, func(t *testing.T) {
			if err := tc.pol.Validate(); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}

	invalid := []struct {
		name string
		pol  provenance.Policy
		want string
	}{
		{"empty policy", provenance.Policy{}, "neither identities nor pinned keys"},
		{"identities without trusted root", provenance.Policy{Identities: []provenance.Identity{id}}, "requires an initialized trusted root"},
		{"invalid identity", provenance.Policy{Identities: []provenance.Identity{{Subject: "x"}}, TrustedRoot: s.TrustedRoot()}, "Issuer"},
		{"zero-value pinned key", provenance.Policy{Keys: []provenance.PinnedKey{{}}}, "is uninitialized"},
	}
	for _, tc := range invalid {
		t.Run("invalid "+tc.name, func(t *testing.T) {
			if err := tc.pol.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestVerifyObjectShapes(t *testing.T) {
	ctx := context.Background()
	s := provtest.New(t)
	const (
		subj1 = "alice@example.com"
		subj2 = "bob@example.com"
		iss   = "https://accounts.example.com"
	)
	leaf1, ecKey1 := s.Leaf(t, subj1, iss)
	leaf2, ecKey2 := s.Leaf(t, subj2, iss)
	ssh1 := provtest.NewSSHKey(t)
	ssh2 := provtest.NewSSHKey(t)
	pgp1 := provtest.NewOpenPGPKey(t)
	pkSSH1 := provenance.PinnedSSH(t, ssh1.Public())[0]
	pkPGP1 := pinnedOpenPGP(t, pgp1.Public(t))[0]

	commitPayload := provenance.MinimalCommitPayload()
	tagBody := provenance.MinimalTagPayload()

	t.Run("multi-header commit: malformed and unpinned headers before valid SSH or Sigstore header", func(t *testing.T) {
		malformed := pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: []byte("corrupt")})
		unpinnedSig := ssh2.SignatureOver(t, commitPayload, provtest.SSHOptions{})
		validPGP := pgp1.SignatureOver(t, commitPayload, provtest.OpenPGPOptions{})
		raw := provenance.JoinMultiHeaderCommitRaw(commitPayload, provenance.SHA1, malformed, unpinnedSig, validPGP)
		obj := provenance.Object{Kind: provenance.Commit, Format: provenance.SHA1, Raw: raw}

		res, err := provenance.VerifyObject(ctx, obj, provenance.Policy{
			Identities:          []provenance.Identity{{Issuer: iss, Subject: subj1}},
			TrustedRoot:         s.TrustedRoot(),
			RequireTransparency: true,
			Keys:                []provenance.PinnedKey{pkSSH1, pkPGP1},
		})
		if err != nil {
			t.Fatalf("VerifyObject = %v, want nil", err)
		}
		if res.Key == nil || res.Key.Kind != provenance.OpenPGP || res.Key.Fingerprint != pgp1.Fingerprint() || res.Identity != nil {
			t.Fatalf("Result = %+v, want OpenPGP %s", res, pgp1.Fingerprint())
		}
	})

	t.Run("single commit header with concatenated armored blocks (wrong identity + matching Sigstore)", func(t *testing.T) {
		raw1 := s.SignedCommit(t, leaf1, ecKey1, commitPayload, provenance.SHA256, provtest.TagOptions{})
		raw2 := s.SignedCommit(t, leaf2, ecKey2, commitPayload, provenance.SHA256, provtest.TagOptions{})
		// Extract both signatures via SignedTag on commitPayload:
		sig1 := s.SignedTag(t, leaf1, ecKey1, commitPayload, provtest.TagOptions{})[len(commitPayload):]
		sig2 := s.SignedTag(t, leaf2, ecKey2, commitPayload, provtest.TagOptions{})[len(commitPayload):]
		_ = raw1
		_ = raw2
		concat := append(append([]byte(nil), sig1...), sig2...)
		raw := provenance.JoinCommitRaw(commitPayload, nil, concat)
		obj := provenance.Object{Kind: provenance.Commit, Format: provenance.SHA256, Raw: raw}

		res, err := provenance.VerifyObject(ctx, obj, provenance.Policy{
			Identities:          []provenance.Identity{{Issuer: iss, Subject: subj2}},
			TrustedRoot:         s.TrustedRoot(),
			RequireTransparency: true,
		})
		if err != nil || res.Identity == nil || res.Identity.Subject != subj2 {
			t.Fatalf("VerifyObject(concat Sigstore) = (%+v, %v), want %s", res, err, subj2)
		}
	})

	t.Run("parallel co-signed annotated tag (P || S1 || S2)", func(t *testing.T) {
		sigSSH := ssh2.SignatureOver(t, tagBody, provtest.SSHOptions{}) // unpinned
		sigSigstore := s.SignedTag(t, leaf1, ecKey1, tagBody, provtest.TagOptions{})[len(tagBody):]
		raw := append(append(append([]byte(nil), tagBody...), sigSSH...), sigSigstore...)
		obj := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: raw}

		res, err := provenance.VerifyObject(ctx, obj, provenance.Policy{
			Identities:          []provenance.Identity{{Issuer: iss, Subject: subj1}},
			TrustedRoot:         s.TrustedRoot(),
			RequireTransparency: true,
			Keys:                []provenance.PinnedKey{pkSSH1},
		})
		if err != nil || res.Identity == nil || res.Identity.Subject != subj1 {
			t.Fatalf("VerifyObject(parallel tag) = (%+v, %v)", res, err)
		}
	})

	t.Run("sequential wrapped co-signed annotated tag (P || S1 || S2 || S3)", func(t *testing.T) {
		// S1 (unpinned ssh2) signs P; S2 (pinned ssh1) signs P||S1; S3 (unaccepted subj2) signs P||S1||S2.
		p1 := ssh2.SignedTag(t, tagBody, provtest.SSHOptions{})
		p2 := ssh1.SignedTag(t, p1, provtest.SSHOptions{})
		p3 := s.SignedTag(t, leaf2, ecKey2, p2, provtest.TagOptions{})
		obj := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: p3}

		res, err := provenance.VerifyObject(ctx, obj, provenance.Policy{
			Identities:          []provenance.Identity{{Issuer: iss, Subject: subj1}},
			TrustedRoot:         s.TrustedRoot(),
			RequireTransparency: true,
			Keys:                []provenance.PinnedKey{pkSSH1},
		})
		if err != nil || res.Key == nil || res.Key.Fingerprint != ssh1.Fingerprint() {
			t.Fatalf("VerifyObject(sequential wrapped tag) = (%+v, %v), want %s", res, err, ssh1.Fingerprint())
		}
	})

	t.Run("fail-closed when no attached signature satisfies policy or context is canceled", func(t *testing.T) {
		raw := ssh2.SignedTag(t, tagBody, provtest.SSHOptions{})
		obj := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: raw}
		if _, err := provenance.VerifyObject(ctx, obj, provenance.Policy{Keys: []provenance.PinnedKey{pkSSH1}}); !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyObject(unpinned) = %v, want ErrUnpinnedKey", err)
		}
		// Non-armor bytes beside a single signature block in a commit header fail closed.
		paddedSig := append([]byte("garbage\n"), ssh1.SignatureOver(t, commitPayload, provtest.SSHOptions{})...)
		paddedCommit := provenance.Object{Kind: provenance.Commit, Format: provenance.SHA1, Raw: provenance.JoinCommitRaw(commitPayload, paddedSig, nil)}
		if _, err := provenance.VerifyObject(ctx, paddedCommit, provenance.Policy{Keys: []provenance.PinnedKey{pkSSH1}}); err == nil {
			t.Fatal("VerifyObject accepted commit header with non-armor prefix")
		}
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := provenance.VerifyObject(cctx, obj, provenance.Policy{Keys: []provenance.PinnedKey{pkSSH1}}); !errors.Is(err, context.Canceled) {
			t.Fatalf("VerifyObject(canceled) = %v, want context.Canceled", err)
		}
	})
}

// TestVerifyObjectExistentialProperty proves REQ-verify-multi-object:
// across multi-signature commits and tags combining malformed, unpinned,
// wrong-identity, and valid Sigstore/SSH/OpenPGP signatures in arbitrary
// positions, VerifyObject succeeds iff at least one attached signature
// verifies over the exact signed payload and matches policy.
func TestVerifyObjectExistentialProperty(t *testing.T) {
	ctx := context.Background()
	s := provtest.New(t)
	const (
		goodSubj = "good@example.com"
		badSubj  = "other@example.com"
		iss      = "https://accounts.example.com"
	)
	goodLeaf, goodEC := s.Leaf(t, goodSubj, iss)
	badLeaf, badEC := s.Leaf(t, badSubj, iss)
	goodSSH := provtest.NewSSHKey(t)
	badSSH := provtest.NewSSHKey(t)
	goodPGP := provtest.NewOpenPGPKey(t)
	badPGP := provtest.NewOpenPGPKey(t)

	pol := provenance.Policy{
		Identities:          []provenance.Identity{{Issuer: iss, Subject: goodSubj}},
		TrustedRoot:         s.TrustedRoot(),
		RequireTransparency: true,
		Keys: []provenance.PinnedKey{
			provenance.PinnedSSH(t, goodSSH.Public())[0],
			pinnedOpenPGP(t, goodPGP.Public(t))[0],
		},
	}

	rapid.Check(t, func(rt *rapid.T) {
		msg := rapid.StringMatching(`[A-Za-z0-9 ]{1,24}`).Draw(rt, "msg")
		useCommit := rapid.Bool().Draw(rt, "useCommit")
		var payload []byte
		if useCommit {
			payload = []byte("tree 0123456789abcdef0123456789abcdef01234567\n" +
				"author A <a@example.com> 1700000000 +0000\n" +
				"committer A <a@example.com> 1700000000 +0000\n\n" + msg + "\n")
		} else {
			payload = []byte("object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\n" +
				"tagger A <a@example.com> 1700000000 +0000\n\n" + msg + "\n")
		}

		makeSig := func(valid bool, kindIdx int) []byte {
			if valid {
				switch kindIdx {
				case 0:
					return s.SignedTag(t, goodLeaf, goodEC, payload, provtest.TagOptions{})[len(payload):]
				case 1:
					return goodSSH.SignatureOver(t, payload, provtest.SSHOptions{})
				default:
					return goodPGP.SignatureOver(t, payload, provtest.OpenPGPOptions{})
				}
			}
			switch kindIdx {
			case 0:
				return s.SignedTag(t, badLeaf, badEC, payload, provtest.TagOptions{})[len(payload):]
			case 1:
				return badSSH.SignatureOver(t, payload, provtest.SSHOptions{})
			case 2:
				return badPGP.SignatureOver(t, payload, provtest.OpenPGPOptions{})
			default:
				return pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: []byte("corrupt")})
			}
		}

		count := rapid.IntRange(1, 4).Draw(rt, "sigCount")
		sigs := make([][]byte, count)
		anyValid := false
		for i := range count {
			v := rapid.Bool().Draw(rt, "valid")
			if v {
				anyValid = true
				sigs[i] = makeSig(true, rapid.IntRange(0, 2).Draw(rt, "goodKind"))
			} else {
				sigs[i] = makeSig(false, rapid.IntRange(0, 3).Draw(rt, "badKind"))
			}
		}

		var obj provenance.Object
		if useCommit {
			format := provenance.SHA1
			if rapid.Bool().Draw(rt, "sha256") {
				format = provenance.SHA256
			}
			if rapid.Bool().Draw(rt, "concatSingleHeader") {
				joined := bytes.Join(sigs, nil)
				if format == provenance.SHA1 {
					obj = provenance.Object{Kind: provenance.Commit, Format: format, Raw: provenance.JoinCommitRaw(payload, joined, nil)}
				} else {
					obj = provenance.Object{Kind: provenance.Commit, Format: format, Raw: provenance.JoinCommitRaw(payload, nil, joined)}
				}
			} else {
				obj = provenance.Object{Kind: provenance.Commit, Format: format, Raw: provenance.JoinMultiHeaderCommitRaw(payload, format, sigs...)}
			}
		} else {
			raw := append([]byte(nil), payload...)
			for _, sg := range sigs {
				raw = append(raw, sg...)
			}
			obj = provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: raw}
		}

		res, err := provenance.VerifyObject(ctx, obj, pol)
		if anyValid {
			if err != nil || res == nil || (res.Identity == nil) == (res.Key == nil) {
				t.Fatalf("expected existential match, got res=%+v err=%v", res, err)
			}
		} else {
			if err == nil || res != nil {
				t.Fatalf("expected fail-closed rejection, got res=%+v err=%v", res, err)
			}
		}
	})
}

func TestVerifyImageCarriersShapesAndProperty(t *testing.T) {
	ctx := context.Background()
	s := provtest.New(t)
	const (
		goodSubj = "builder@example.com"
		badSubj  = "other@example.com"
		iss      = "https://accounts.example.com"
		dig      = "sha256:8d1b7cf2f8a1f2a1e1c4b5d0a2f2e8e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5"
	)
	goodPKIX := provtest.NewPKIXKey(t)
	badPKIX := provtest.NewPKIXKey(t)
	pkPin := pinnedPKIX(t, goodPKIX.Public())[0]

	pol := provenance.Policy{
		Identities:  []provenance.Identity{{Issuer: iss, Subject: goodSubj}},
		TrustedRoot: s.TrustedRoot(),
		Keys:        []provenance.PinnedKey{pkPin},
	}

	if _, err := provenance.VerifyImageCarriers(ctx, dig, nil, pol); err == nil || !strings.Contains(err.Error(), "no image carriers") {
		t.Fatalf("empty carriers = %v, want no-carriers error", err)
	}

	// Key-signed simple-signing envelope carrying a RekorBundle (as cosign sign --key writes by default)
	// routes to pinned PKIX verification under VerifyImageCarriers and returns ErrSignatureKind under
	// keyless VerifyImage / HasImageTime.
	envWithRekor := goodPKIX.Envelope(t, dig, provtest.PKIXCarrierOptions{})
	envWithRekor.RekorBundle = `{"SignedEntryTimestamp":"e30=","Payload":{"body":"e30=","integratedTime":1,"logIndex":1,"logID":"00"}}`
	resKeyRekor, err := provenance.VerifyImageCarriers(ctx, dig, []provenance.ImageCarrier{envWithRekor}, pol)
	if err != nil || resKeyRekor.Key == nil || resKeyRekor.Key.Fingerprint != goodPKIX.Fingerprint() {
		t.Fatalf("VerifyImageCarriers(key-signed envelope with RekorBundle) = (%+v, %v)", resKeyRekor, err)
	}
	if _, err := provenance.VerifyImage(ctx, dig, envWithRekor, provenance.Identity{Issuer: iss, Subject: goodSubj}, s.TrustedRoot()); !errors.Is(err, provenance.ErrSignatureKind) {
		t.Fatalf("VerifyImage(key-signed envelope with RekorBundle) = %v, want ErrSignatureKind", err)
	}
	if _, err := provenance.HasImageTime(envWithRekor); !errors.Is(err, provenance.ErrSignatureKind) {
		t.Fatalf("HasImageTime(key-signed envelope with RekorBundle) = %v, want ErrSignatureKind", err)
	}

	// Ambiguous SigstoreBundle setting both verificationMaterial.publicKey and certificate fails closed everywhere.
	ambiguous := provenance.SigstoreBundle{JSON: []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"publicKey":{"hint":"aA=="},"certificate":{"rawBytes":"aA=="}},"dsseEnvelope":{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"aA=="}]}}`)}
	if _, err := provenance.VerifyImageCarriers(ctx, dig, []provenance.ImageCarrier{ambiguous}, pol); err == nil || errors.Is(err, provenance.ErrSignatureKind) {
		t.Fatalf("VerifyImageCarriers(ambiguous bundle) = %v, want structural error", err)
	}
	if _, err := provenance.VerifyImagePinned(dig, ambiguous, []provenance.PinnedKey{pkPin}); err == nil || errors.Is(err, provenance.ErrSignatureKind) {
		t.Fatalf("VerifyImagePinned(ambiguous bundle) = %v, want structural error", err)
	}
	if _, err := provenance.HasImageTime(ambiguous); err == nil || errors.Is(err, provenance.ErrSignatureKind) {
		t.Fatalf("HasImageTime(ambiguous bundle) = %v, want structural error", err)
	}

	rapid.Check(t, func(rt *rapid.T) {
		rawHash := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "hash")
		d := "sha256:" + hex.EncodeToString(rawHash)
		wrongHash := append([]byte(nil), rawHash...)
		wrongHash[0] ^= 0xff
		wrongDig := "sha256:" + hex.EncodeToString(wrongHash)

		count := rapid.IntRange(1, 4).Draw(rt, "carrierCount")
		carriers := make([]provenance.ImageCarrier, count)
		anyValid := false
		for i := range count {
			if rapid.Bool().Draw(rt, "valid") {
				anyValid = true
				switch rapid.IntRange(0, 3).Draw(rt, "goodCarrier") {
				case 0:
					carriers[i] = s.Bundle(t, d, goodSubj, iss, provtest.BundleOptions{})
				case 1:
					carriers[i] = s.Envelope(t, d, goodSubj, iss, provtest.EnvelopeOptions{})
				case 2:
					carriers[i] = goodPKIX.Bundle(t, d, provtest.PKIXCarrierOptions{})
				default:
					carriers[i] = goodPKIX.Envelope(t, d, provtest.PKIXCarrierOptions{})
				}
			} else {
				switch rapid.IntRange(0, 4).Draw(rt, "badCarrier") {
				case 0:
					carriers[i] = s.Bundle(t, d, badSubj, iss, provtest.BundleOptions{})
				case 1:
					carriers[i] = badPKIX.Bundle(t, d, provtest.PKIXCarrierOptions{})
				case 2:
					carriers[i] = goodPKIX.Bundle(t, wrongDig, provtest.PKIXCarrierOptions{})
				case 3:
					carriers[i] = provenance.SigstoreBundle{JSON: []byte("{corrupt")}
				default:
					carriers[i] = badPKIX.Envelope(t, d, provtest.PKIXCarrierOptions{})
				}
			}
		}

		res, err := provenance.VerifyImageCarriers(ctx, d, carriers, pol)
		if anyValid {
			if err != nil || res == nil || (res.Identity == nil) == (res.Key == nil) {
				t.Fatalf("expected existential carrier match, got res=%+v err=%v", res, err)
			}
		} else {
			if err == nil || res != nil {
				t.Fatalf("expected fail-closed carrier rejection, got res=%+v err=%v", res, err)
			}
		}
	})
}
