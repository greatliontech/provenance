package provenance_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/greatliontech/provenance"
	"github.com/greatliontech/provenance/provtest"
	"pgregory.net/rapid"
)

func pinnedPKIX(t *testing.T, blocks ...string) []provenance.PinnedKey {
	t.Helper()
	out := make([]provenance.PinnedKey, 0, len(blocks))
	for _, b := range blocks {
		k, err := provenance.ParsePinnedKey(provenance.PKIX, b)
		if err != nil {
			t.Fatalf("ParsePinnedKey(PKIX): %v", err)
		}
		out = append(out, k)
	}
	return out
}

func rsaBitsPKIXPEM(t *testing.T, bits int) string {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
	if err != nil {
		t.Fatal(err)
	}
	n.SetBit(n, bits-1, 1)
	n.SetBit(n, 0, 1)
	spki, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
}

func ecdsaCurvePKIXPEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
}

func x25519PKIXPEM(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
}

func TestParsePinnedKeyPKIX(t *testing.T) {
	ecKey := provtest.NewPKIXKey(t)
	edKey := provtest.NewPKIXEd25519Key(t)
	rsaKey := provtest.NewPKIXRSAKey(t)
	s := provtest.New(t)
	leaf, privEC := s.Leaf(t, "signer@example.com", "https://accounts.example.com")
	privDER, err := x509.MarshalPKCS8PrivateKey(privEC)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	certPEM := provtest.PEM(t, leaf)

	cases := []struct {
		name  string
		block string
		want  string
	}{
		{"ECDSA P-256 PUBLIC KEY", ecKey.Public(), ""},
		{"ECDSA P-384 PUBLIC KEY", ecdsaCurvePKIXPEM(t, elliptic.P384()), ""},
		{"ECDSA P-521 PUBLIC KEY", ecdsaCurvePKIXPEM(t, elliptic.P521()), ""},
		{"Ed25519 PUBLIC KEY", edKey.Public(), ""},
		{"RSA-2048 PUBLIC KEY", rsaKey.Public(), ""},
		{"leading and trailing newline", "\n" + ecKey.Public() + "\n", ""},
		{"CRLF line endings", strings.ReplaceAll(ecKey.Public(), "\n", "\r\n"), ""},
		{"two blocks", ecKey.Public() + edKey.Public(), "more than one armor header line"},
		{"bytes after block", ecKey.Public() + "extra\n", "beside its armored block"},
		{"private key block", privPEM, "a private key is no pinned key"},
		{"certificate block", certPEM, `a block labelled "CERTIFICATE"`},
		{"PEM header line inside block", strings.Replace(ecKey.Public(), "-----BEGIN PUBLIC KEY-----\n", "-----BEGIN PUBLIC KEY-----\nComment: x\n\n", 1), "blank or padded"},
		{"blank edge on body line", provtest.BlankEdge(t, ecKey.Public(), "trailing"), "blank or padded"},
		{"RSA key below 2048 bits (1024)", rsaBitsPKIXPEM(t, 1024), "below 2048-bit minimum"},
		{"RSA key at 2047-bit boundary", rsaBitsPKIXPEM(t, 2047), "below 2048-bit minimum"},
		{"unsupported ECDSA curve P-224", ecdsaCurvePKIXPEM(t, elliptic.P224()), "unsupported ECDSA curve"},
		{"unsupported key type X25519", x25519PKIXPEM(t), "unsupported public key type"},
		{"malformed SPKI DER", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x01}})), "PKIX public key"},
		{"empty", "", "does not begin with an armor header line"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := provenance.ParsePinnedKey(provenance.PKIX, tc.block)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("ParsePinnedKey(PKIX) = %+v, %v; want error containing %q", k, err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePinnedKey(PKIX) = %v, want nil", err)
			}
			if k.Kind() != provenance.PKIX || !strings.HasPrefix(k.Fingerprint(), "sha256:") || len(k.Fingerprint()) != len("sha256:")+64 {
				t.Fatalf("PinnedKey = kind=%q fp=%q", k.Kind(), k.Fingerprint())
			}
		})
	}
}

func TestVerifyImagePinnedShapes(t *testing.T) {
	const digest = "sha256:8d1b7cf2f8a1f2a1e1c4b5d0a2f2e8e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5"
	otherDigest := "sha256:" + strings.Repeat("ab", 32)

	ecKey := provtest.NewPKIXKey(t)
	edKey := provtest.NewPKIXEd25519Key(t)
	rsaKey := provtest.NewPKIXRSAKey(t)
	otherKey := provtest.NewPKIXKey(t)
	sshKey := provtest.NewSSHKey(t)

	ring := pinnedPKIX(t, ecKey.Public(), edKey.Public(), rsaKey.Public())

	for name, k := range map[string]*provtest.PKIXKey{
		"ecdsa":   ecKey,
		"ed25519": edKey,
		"rsa":     rsaKey,
	} {
		t.Run(name+" bundle and envelope verify", func(t *testing.T) {
			b := k.Bundle(t, digest, provtest.PKIXCarrierOptions{})
			vk, err := provenance.VerifyImagePinned(digest, b, ring)
			if err != nil || vk.Kind != provenance.PKIX || vk.Fingerprint != k.Fingerprint() {
				t.Fatalf("bundle VerifyImagePinned = %+v, %v", vk, err)
			}
			e := k.Envelope(t, digest, provtest.PKIXCarrierOptions{})
			vk, err = provenance.VerifyImagePinned(digest, e, ring)
			if err != nil || vk.Kind != provenance.PKIX || vk.Fingerprint != k.Fingerprint() {
				t.Fatalf("envelope VerifyImagePinned = %+v, %v", vk, err)
			}
			// Uppercase hex of same digest matches as decoded bytes.
			upper := "sha256:" + strings.ToUpper(strings.TrimPrefix(digest, "sha256:"))
			if _, err := provenance.VerifyImagePinned(upper, b, ring); err != nil {
				t.Fatalf("uppercase digest failed: %v", err)
			}
		})
	}

	t.Run("keyless carriers return ErrSignatureKind", func(t *testing.T) {
		s := provtest.New(t)
		kb := s.Bundle(t, digest, "signer@example.com", "https://accounts.example.com", provtest.BundleOptions{})
		if _, err := provenance.VerifyImagePinned(digest, kb, ring); !errors.Is(err, provenance.ErrSignatureKind) {
			t.Fatalf("keyless bundle = %v, want ErrSignatureKind", err)
		}
		ke := s.Envelope(t, digest, "signer@example.com", "https://accounts.example.com", provtest.EnvelopeOptions{})
		if _, err := provenance.VerifyImagePinned(digest, ke, ring); !errors.Is(err, provenance.ErrSignatureKind) {
			t.Fatalf("keyless envelope = %v, want ErrSignatureKind", err)
		}
	})

	t.Run("unpinned or missing PKIX keys return ErrUnpinnedKey", func(t *testing.T) {
		b := otherKey.Bundle(t, digest, provtest.PKIXCarrierOptions{})
		if _, err := provenance.VerifyImagePinned(digest, b, ring); !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("unpinned bundle = %v, want ErrUnpinnedKey", err)
		}
		if _, err := provenance.VerifyImagePinned(digest, b, nil); !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("empty ring = %v, want ErrUnpinnedKey", err)
		}
		sshOnly := provenance.PinnedSSH(t, sshKey.Public())
		if _, err := provenance.VerifyImagePinned(digest, b, sshOnly); !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("SSH-only ring = %v, want ErrUnpinnedKey", err)
		}
		// VerifyPinned for git objects ignores PKIX keys cleanly.
		gitTag := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: sshKey.SignedTag(t, provenance.MinimalTagPayload(), provtest.SSHOptions{})}
		if _, err := provenance.VerifyPinned(gitTag, ring); !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned with PKIX-only ring = %v, want ErrUnpinnedKey", err)
		}
	})

	t.Run("digest mismatch fails closed after signature verification", func(t *testing.T) {
		b := ecKey.Bundle(t, otherDigest, provtest.PKIXCarrierOptions{})
		if _, err := provenance.VerifyImagePinned(digest, b, ring); err == nil || errors.Is(err, provenance.ErrUnpinnedKey) || !strings.Contains(err.Error(), "no subject matching") {
			t.Fatalf("bundle wrong digest = %v, want subject-digest mismatch error (not ErrUnpinnedKey)", err)
		}
		e := ecKey.Envelope(t, digest, provtest.PKIXCarrierOptions{NamedDigest: otherDigest})
		if _, err := provenance.VerifyImagePinned(digest, e, ring); err == nil || errors.Is(err, provenance.ErrUnpinnedKey) || !strings.Contains(err.Error(), "not the digest in hand") {
			t.Fatalf("envelope wrong digest = %v, want digest mismatch error", err)
		}
	})

	t.Run("carrier structural failures", func(t *testing.T) {
		for cname, o := range map[string]provtest.PKIXCarrierOptions{
			"wrong media type": {MediaType: "application/vnd.dev.sigstore.bundle.v0.2+json"},
			"two signatures":   {TwoSignatures: true},
			"wrong predicate":  {Predicate: "https://slsa.dev/provenance/v1"},
		} {
			if _, err := provenance.VerifyImagePinned(digest, ecKey.Bundle(t, digest, o), ring); err == nil {
				t.Errorf("%s verified", cname)
			}
		}
		tampered := ecKey.Envelope(t, digest, provtest.PKIXCarrierOptions{})
		tampered.Payload = append([]byte(nil), tampered.Payload...)
		tampered.Payload[len(tampered.Payload)-2] ^= 0x01
		if _, err := provenance.VerifyImagePinned(digest, tampered, ring); !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Errorf("tampered envelope payload = %v, want ErrUnpinnedKey", err)
		}
	})
}

// TestVerifyImagePinnedProperty proves REQ-image-pinned-key across key
// algorithms, carrier formats, key rings, digests, and payload mutations.
func TestVerifyImagePinnedProperty(t *testing.T) {
	keys := []*provtest.PKIXKey{
		provtest.NewPKIXKey(t),
		provtest.NewPKIXEd25519Key(t),
		provtest.NewPKIXRSAKey(t),
	}
	unpinned := provtest.NewPKIXKey(t)
	pinned := make([]provenance.PinnedKey, len(keys))
	for i, k := range keys {
		pk, err := provenance.ParsePinnedKey(provenance.PKIX, k.Public())
		if err != nil {
			t.Fatal(err)
		}
		pinned[i] = pk
	}

	rapid.Check(t, func(rt *rapid.T) {
		rawHash := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "hash")
		dig := "sha256:" + hex.EncodeToString(rawHash)
		ki := rapid.IntRange(0, len(keys)-1).Draw(rt, "keyIdx")
		signer := keys[ki]
		useBundle := rapid.Bool().Draw(rt, "useBundle")

		var c provenance.ImageCarrier
		if useBundle {
			c = signer.Bundle(t, dig, provtest.PKIXCarrierOptions{})
		} else {
			c = signer.Envelope(t, dig, provtest.PKIXCarrierOptions{})
		}

		// Valid verification against full ring returns exact signer fingerprint.
		vk, err := provenance.VerifyImagePinned(dig, c, pinned)
		if err != nil || vk.Kind != provenance.PKIX || vk.Fingerprint != signer.Fingerprint() {
			t.Fatalf("VerifyImagePinned = %+v, %v; want %s", vk, err, signer.Fingerprint())
		}

		// Different digest fails closed.
		flippedHash := append([]byte(nil), rawHash...)
		flippedHash[0] ^= 0xff
		wrongDig := "sha256:" + hex.EncodeToString(flippedHash)
		if _, err := provenance.VerifyImagePinned(wrongDig, c, pinned); err == nil {
			t.Fatal("mismatched digest verified")
		}

		// Carrier signed by unpinned key fails with ErrUnpinnedKey.
		var uc provenance.ImageCarrier
		if useBundle {
			uc = unpinned.Bundle(t, dig, provtest.PKIXCarrierOptions{})
		} else {
			uc = unpinned.Envelope(t, dig, provtest.PKIXCarrierOptions{})
		}
		if _, err := provenance.VerifyImagePinned(dig, uc, pinned); !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("unpinned carrier = %v, want ErrUnpinnedKey", err)
		}
	})
}
