package provenance_test

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/greatliontech/provenance"
	"github.com/greatliontech/provenance/provtest"
	"pgregory.net/rapid"
)

func pinnedOpenPGP(t *testing.T, blocks ...string) []provenance.PinnedKey {
	t.Helper()
	keys := make([]provenance.PinnedKey, 0, len(blocks))
	for _, b := range blocks {
		k, err := provenance.ParsePinnedKey(provenance.OpenPGP, b)
		if err != nil {
			t.Fatalf("ParsePinnedKey: %v", err)
		}
		keys = append(keys, k)
	}
	return keys
}

// What the verifier judges of an OpenPGP signature is judged
// (REQ-verify-pinned-key, REQ-verify-fail-closed): the signer among
// the pinned keys, a subkey resolved to its primary, the signature's
// mode and hash; and what verifies is a pinned key over the raw
// payload, in both object forms, whatever armor headers the block
// carries.
func TestVerifyPinnedOpenPGPShapes(t *testing.T) {
	key := provtest.NewOpenPGPKey(t)
	other := provtest.NewOpenPGPKey(t)
	sub := provtest.NewOpenPGPKey(t).WithSigningSubkey(t)
	pinned := pinnedOpenPGP(t, key.Public(t))
	tagPayload := provenance.MinimalTagPayload()
	commitPayload := provenance.MinimalCommitPayload()
	tagOf := func(t *testing.T, k *provtest.OpenPGPKey, o provtest.OpenPGPOptions) provenance.Object {
		t.Helper()
		return provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: k.SignedTag(t, tagPayload, o)}
	}

	t.Run("a tag verifies", func(t *testing.T) {
		vk, err := provenance.VerifyPinned(tagOf(t, key, provtest.OpenPGPOptions{}), pinned)
		if err != nil || vk.Kind != provenance.OpenPGP || vk.Fingerprint != key.Fingerprint() {
			t.Fatalf("VerifyPinned = %+v, %v; want openpgp %s", vk, err, key.Fingerprint())
		}
	})
	for _, format := range []provenance.ObjectFormat{provenance.SHA1, provenance.SHA256} {
		t.Run("a commit verifies in the "+string(format)+" form", func(t *testing.T) {
			raw := key.SignedCommit(t, commitPayload, format, provtest.OpenPGPOptions{})
			if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Commit, Format: format, Raw: raw}, pinned); err != nil {
				t.Fatalf("VerifyPinned = %v, want nil", err)
			}
		})
	}
	t.Run("a signing subkey's signature names its primary key", func(t *testing.T) {
		vk, err := provenance.VerifyPinned(tagOf(t, sub, provtest.OpenPGPOptions{}), pinnedOpenPGP(t, sub.Public(t)))
		if err != nil || vk.Fingerprint != sub.Fingerprint() {
			t.Fatalf("VerifyPinned(subkey) = %+v, %v; want %s", vk, err, sub.Fingerprint())
		}
	})
	t.Run("armor header lines are the armor's", func(t *testing.T) {
		if _, err := provenance.VerifyPinned(tagOf(t, key, provtest.OpenPGPOptions{Headers: map[string]string{"Comment": "see -----BEGIN x-----"}}), pinned); err != nil {
			t.Fatalf("VerifyPinned(headers) = %v, want nil", err)
		}
	})
	t.Run("sha512 verifies", func(t *testing.T) {
		if _, err := provenance.VerifyPinned(tagOf(t, key, provtest.OpenPGPOptions{Hash: crypto.SHA512}), pinned); err != nil {
			t.Fatalf("VerifyPinned(sha512) = %v, want nil", err)
		}
	})
	for _, tt := range []struct {
		name     string
		key      *provtest.OpenPGPKey
		keys     []provenance.PinnedKey
		o        provtest.OpenPGPOptions
		want     string
		unpinned bool // the failure is ErrUnpinnedKey: the pinned keys do not vouch
	}{
		{"signed by an unpinned key", other, pinned, provtest.OpenPGPOptions{}, "unpinned key", true},
		{"a text-mode signature", key, pinned, provtest.OpenPGPOptions{Text: true}, "not a binary-mode one", false},
		{"a subkey's signature under another key", sub, pinned, provtest.OpenPGPOptions{}, "unpinned key", true},
		{"a critical notation", key, pinned, provtest.OpenPGPOptions{Critical: true}, "critical notation", false},
		{"bytes after the signature packet", key, pinned, provtest.OpenPGPOptions{Trailing: []byte("JUNKJUNKJUNK")}, "signature packet", false},
		{"a second signature packet", key, pinned, provtest.OpenPGPOptions{Second: other}, "holds 2 packets", false},
		{"an unreadable packet before the signature", key, pinned, provtest.OpenPGPOptions{UnreadableBefore: true}, "signature packet", false},
		{"an unreadable packet after the signature", key, pinned, provtest.OpenPGPOptions{UnreadableAfter: true}, "signature packet", false},
		{"an unreadable certification-typed packet after the signature", key, pinned, provtest.OpenPGPOptions{UnreadableCertificationAfter: true}, "signature packet", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := provenance.VerifyPinned(tagOf(t, tt.key, tt.o), tt.keys)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("VerifyPinned = %v, want %q", err, tt.want)
			}
			if errors.Is(err, provenance.ErrUnpinnedKey) != tt.unpinned {
				t.Fatalf("VerifyPinned = %v; ErrUnpinnedKey = %v, want %v", err, !tt.unpinned, tt.unpinned)
			}
		})
	}
	// A signature block's lines are read as written: one the armor
	// decoder would trim is unreadable, whatever follows it.
	for _, where := range []string{"trailing", "footer", "checksum"} {
		t.Run("a signature line with a blank edge: "+where, func(t *testing.T) {
			obj := tagOf(t, key, provtest.OpenPGPOptions{})
			obj.Raw = []byte(provtest.BlankEdge(t, string(obj.Raw), where))
			if _, err := provenance.VerifyPinned(obj, pinned); err == nil || !strings.Contains(err.Error(), "blank edge") {
				t.Fatalf("VerifyPinned = %v, want a blank edge refused", err)
			}
		})
	}
	t.Run("a junk line among the signature's armor headers before an indented header line", func(t *testing.T) {
		obj := tagOf(t, key, provtest.OpenPGPOptions{})
		obj.Raw = []byte(provtest.JunkHeader(t, string(obj.Raw)))
		if _, err := provenance.VerifyPinned(obj, pinned); err == nil || !strings.Contains(err.Error(), "no armor header line") {
			t.Fatalf("VerifyPinned = %v, want the junk line refused", err)
		}
	})
	t.Run("a signature header line with a late colon before an indented header line with one", func(t *testing.T) {
		obj := tagOf(t, key, provtest.OpenPGPOptions{})
		obj.Raw = []byte(provtest.LateColonHeader(t, string(obj.Raw)))
		if _, err := provenance.VerifyPinned(obj, pinned); err == nil || !strings.Contains(err.Error(), "second armor header line") {
			t.Fatalf("VerifyPinned = %v, want the landing line refused", err)
		}
	})
	t.Run("a signature body line ending CRLF verifies", func(t *testing.T) {
		obj := tagOf(t, key, provtest.OpenPGPOptions{})
		re := regexp.MustCompile(`(?m)^([A-Za-z0-9+/]{16,}=*)\n`)
		if loc := re.FindIndex(obj.Raw); loc == nil {
			t.Fatal("no body line in the signature")
		} else {
			obj.Raw = append(append(append([]byte(nil), obj.Raw[:loc[1]-1]...), '\r', '\n'), obj.Raw[loc[1]:]...)
		}
		if _, err := provenance.VerifyPinned(obj, pinned); err != nil {
			t.Fatalf("VerifyPinned = %v, want nil", err)
		}
	})
	t.Run("a signature header line with a trailing blank verifies", func(t *testing.T) {
		obj := tagOf(t, key, provtest.OpenPGPOptions{Headers: map[string]string{"Comment": "pasted"}})
		obj.Raw = bytes.Replace(obj.Raw, []byte("Comment: pasted\n"), []byte("Comment: pasted \n"), 1)
		if !bytes.Contains(obj.Raw, []byte("Comment: pasted \n")) {
			t.Fatal("no header line to edge")
		}
		if _, err := provenance.VerifyPinned(obj, pinned); err != nil {
			t.Fatalf("VerifyPinned = %v, want nil", err)
		}
	})
	t.Run("the signature is judged at its own creation time", func(t *testing.T) {
		// A key made two years ago and valid for one, expired today: a
		// signature claiming a time within the year verifies today and
		// always — expiry counts by the signature's claim, never by the
		// clock. No signer makes a signature claiming a time past its
		// key's expiry, so that refusal has no witness.
		now := time.Now()
		expiring := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-2 * 365 * 24 * time.Hour), Lifetime: 365 * 24 * time.Hour})
		epinned := pinnedOpenPGP(t, expiring.Public(t))
		within := provtest.OpenPGPOptions{SignedAt: now.Add(-2*365*24*time.Hour + 24*time.Hour)}
		if _, err := provenance.VerifyPinned(tagOf(t, expiring, within), epinned); err != nil {
			t.Fatalf("VerifyPinned(signed within the key's validity) = %v, want nil", err)
		}
		// A signature valid for a second, made an hour ago by a key
		// made before it: never expired at its own creation.
		old := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		if _, err := provenance.VerifyPinned(tagOf(t, old, provtest.OpenPGPOptions{SignedAt: now.Add(-time.Hour), SigLifetime: time.Second}), pinnedOpenPGP(t, old.Public(t))); err != nil {
			t.Fatalf("VerifyPinned(an expiring signature) = %v, want nil", err)
		}
		// The refusals the rule makes, from a signer judging nothing:
		// a signature claiming a time before the key's creation, one
		// claiming a time past its expiry.
		if _, err := provenance.VerifyPinned(tagOf(t, old, provtest.OpenPGPOptions{SignedAt: now.Add(-4 * time.Hour), Forced: true}), pinnedOpenPGP(t, old.Public(t))); err == nil || !strings.Contains(err.Error(), "not yet created") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(signed before the key's creation) = %v, want refusal", err)
		}
		if _, err := provenance.VerifyPinned(tagOf(t, expiring, provtest.OpenPGPOptions{Forced: true}), epinned); err == nil || !strings.Contains(err.Error(), "key was expired") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(signed after the key's expiry) = %v, want expired", err)
		}
		// The subkey likewise: its own expiry, its binding's own
		// lifetime, its creation — and its revocations, soft from their
		// time and hard against every signature.
		subExpiring := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)}).
			WithSigningSubkeyWith(t, provtest.SubkeyOptions{Created: now.Add(-2 * time.Hour), Lifetime: 30 * time.Minute})
		sePinned := pinnedOpenPGP(t, subExpiring.Public(t))
		if _, err := provenance.VerifyPinned(tagOf(t, subExpiring, provtest.OpenPGPOptions{SignedAt: now.Add(-2*time.Hour + 10*time.Minute)}), sePinned); err != nil {
			t.Fatalf("VerifyPinned(subkey signed within its validity) = %v, want nil", err)
		}
		if _, err := provenance.VerifyPinned(tagOf(t, subExpiring, provtest.OpenPGPOptions{ForcedSubkey: true}), sePinned); err == nil || !strings.Contains(err.Error(), "subkey was expired") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(subkey signed after its expiry) = %v, want subkey expired", err)
		}
		if _, err := provenance.VerifyPinned(tagOf(t, subExpiring, provtest.OpenPGPOptions{ForcedSubkey: true, SignedAt: now.Add(-150 * time.Minute)}), sePinned); err == nil || !strings.Contains(err.Error(), "subkey was not yet created") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(subkey signed before its creation) = %v, want refusal", err)
		}
		bindingLapsed := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)}).
			WithSigningSubkeyWith(t, provtest.SubkeyOptions{Created: now.Add(-2 * time.Hour), BindingLifetime: 30 * time.Minute})
		if _, err := provenance.VerifyPinned(tagOf(t, bindingLapsed, provtest.OpenPGPOptions{ForcedSubkey: true}), pinnedOpenPGP(t, bindingLapsed.Public(t))); err == nil || !strings.Contains(err.Error(), "binding had lapsed") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(subkey signed after its binding lapsed) = %v, want refusal", err)
		}
		selfLapsed := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)}).ReSignForA(t, now.Add(-2*time.Hour), 30*time.Minute)
		if _, err := provenance.VerifyPinned(tagOf(t, selfLapsed, provtest.OpenPGPOptions{Forced: true}), pinnedOpenPGP(t, selfLapsed.Public(t))); err == nil || !strings.Contains(err.Error(), "self-signature had lapsed") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(signed after the self-signature lapsed) = %v, want refusal", err)
		}
		subRevoked := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)}).WithSigningSubkeyWith(t, provtest.SubkeyOptions{Created: now.Add(-3 * time.Hour)})
		subBefore := subRevoked.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		subAfter := subRevoked.SignedTag(t, tagPayload, provtest.OpenPGPOptions{})
		srPinned := pinnedOpenPGP(t, subRevoked.RevokeSubkey(t, now.Add(-time.Hour)).Public(t))
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: subBefore}, srPinned); err != nil {
			t.Fatalf("VerifyPinned(subkey signed before its revocation) = %v, want nil", err)
		}
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: subAfter}, srPinned); err == nil || !strings.Contains(err.Error(), "subkey was revoked") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(subkey signed after its revocation) = %v, want subkey revoked", err)
		}
		subCompromised := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)}).WithSigningSubkeyWith(t, provtest.SubkeyOptions{Created: now.Add(-3 * time.Hour)})
		subEarly := subCompromised.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: subEarly}, pinnedOpenPGP(t, subCompromised.RevokeSubkeyCompromised(t, now.Add(-time.Hour)).Public(t))); err == nil || !strings.Contains(err.Error(), "subkey was revoked") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(subkey signed before its compromise revocation) = %v, want subkey revoked", err)
		}
		// The primary identity revoked: refused whenever the signature
		// claims, the revocation stating no reason.
		idRevoked := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		idEarly := idRevoked.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: idEarly}, pinnedOpenPGP(t, idRevoked.RevokeIdentity(t, now.Add(-time.Hour)).Public(t))); err == nil || !strings.Contains(err.Error(), "identity was revoked") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(signed before the identity's revocation) = %v, want identity revoked", err)
		}
		// A key whose self-signature states no key flags signs nothing,
		// and the refusal says so rather than naming an unpinned key.
		flagless := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		flaglessSig := flagless.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: flaglessSig}, pinnedOpenPGP(t, flagless.ReSignWithoutFlags(t, now.Add(-time.Hour)).Public(t))); err == nil || !strings.Contains(err.Error(), "key flags do not admit signing") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(a key without key flags) = %v, want the flags named", err)
		}
		// A self-signature carrying a critical notation no verifier
		// knows: the key's own statement, so the key does not vouch.
		notated := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		notatedSig := notated.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: notatedSig}, pinnedOpenPGP(t, notated.ReSignWithCriticalNotation(t, now.Add(-time.Hour)).Public(t))); err == nil || !strings.Contains(err.Error(), "critical notation") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(a self-signature with a critical notation) = %v, want the key not vouching", err)
		}
		// A revocation carrying no reason subpacket at all is hard.
		noReason := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		nrEarly := noReason.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: nrEarly}, pinnedOpenPGP(t, noReason.RevokeWithoutReason(t, now.Add(-time.Hour)).Public(t))); err == nil || !strings.Contains(err.Error(), "key was revoked") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(signed before a revocation without a reason) = %v, want revoked", err)
		}
		// A key re-signed after the signature — its expiry extended, a
		// preference changed — still verifies it: the self-signature's
		// own time is no bound.
		resigned := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		earlier := resigned.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: earlier}, pinnedOpenPGP(t, resigned.ReSign(t, now.Add(-time.Hour)).Public(t))); err != nil {
			t.Fatalf("VerifyPinned(signed before the key's re-signing) = %v, want nil", err)
		}
		// A key superseded an hour ago, a soft revocation: a signature
		// claiming a time before it verifies, one after it is refused; so
		// for retirement. A hard revocation — no reason, compromise —
		// refuses every signature, whenever made.
		revoked := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		before := revoked.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		after := revoked.SignedTag(t, tagPayload, provtest.OpenPGPOptions{})
		rpinned := pinnedOpenPGP(t, revoked.Revoke(t, now.Add(-time.Hour)).Public(t))
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: before}, rpinned); err != nil {
			t.Fatalf("VerifyPinned(signed before the revocation) = %v, want nil", err)
		}
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: after}, rpinned); err == nil || !strings.Contains(err.Error(), "revoked") || !errors.Is(err, provenance.ErrUnpinnedKey) {
			t.Fatalf("VerifyPinned(signed after the revocation) = %v, want revoked", err)
		}
		retired := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
		beforeRetired := retired.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: beforeRetired}, pinnedOpenPGP(t, retired.RevokeRetired(t, now.Add(-time.Hour)).Public(t))); err != nil {
			t.Fatalf("VerifyPinned(signed before retirement) = %v, want nil", err)
		}
		for name, revoke := range map[string]func(*provtest.OpenPGPKey) *provtest.OpenPGPKey{
			"compromise": func(k *provtest.OpenPGPKey) *provtest.OpenPGPKey {
				return k.RevokeCompromised(t, now.Add(-time.Hour))
			},
			"no reason": func(k *provtest.OpenPGPKey) *provtest.OpenPGPKey {
				return k.RevokeNoReason(t, now.Add(-time.Hour))
			},
		} {
			hard := provtest.NewOpenPGPKeyWith(t, provtest.OpenPGPKeyOptions{Created: now.Add(-3 * time.Hour)})
			early := hard.SignedTag(t, tagPayload, provtest.OpenPGPOptions{SignedAt: now.Add(-2 * time.Hour)})
			if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: early}, pinnedOpenPGP(t, revoke(hard).Public(t))); err == nil || !strings.Contains(err.Error(), "revoked") || !errors.Is(err, provenance.ErrUnpinnedKey) {
				t.Fatalf("VerifyPinned(signed before a %s revocation) = %v, want revoked", name, err)
			}
		}
	})
	t.Run("the armor checksum is not judged", func(t *testing.T) {
		raw := []byte(provtest.WithBadChecksum(t, string(key.SignedTag(t, tagPayload, provtest.OpenPGPOptions{}))))
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: raw}, pinned); err != nil {
			t.Fatalf("VerifyPinned(bad checksum) = %v, want nil", err)
		}
	})
	t.Run("a five-byte length past the body", func(t *testing.T) {
		// A length near 2^32 with a few bytes behind it: truncated on
		// every build, never a wrapped length on a 32-bit one.
		for name, body := range map[string][]byte{
			"old format": append([]byte{0x8a, 0xff, 0xff, 0xff, 0xf0}, make([]byte, 32)...),
			"new format": append([]byte{0xc2, 0xff, 0xff, 0xff, 0xff, 0xf0}, make([]byte, 32)...),
		} {
			var b bytes.Buffer
			b.WriteString("-----BEGIN PGP SIGNATURE-----\n\n")
			b.WriteString(base64.StdEncoding.EncodeToString(body))
			b.WriteString("\n-----END PGP SIGNATURE-----\n")
			raw := provenance.CommitSignedWith(t, b.Bytes())
			if _, err := provenance.VerifyPinned(raw, pinned); err == nil || !strings.Contains(err.Error(), "truncated") {
				t.Fatalf("VerifyPinned(%s, five-byte length) = %v, want truncated", name, err)
			}
		}
	})
	t.Run("an empty body", func(t *testing.T) {
		raw := provenance.CommitSignedWith(t, []byte("-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n"))
		if _, err := provenance.VerifyPinned(raw, pinned); err == nil || !strings.Contains(err.Error(), "holds 0 packets") {
			t.Fatalf("VerifyPinned(empty body) = %v, want packet error", err)
		}
	})
	t.Run("a body that is no armor", func(t *testing.T) {
		raw := provenance.CommitSignedWith(t, []byte("-----BEGIN PGP SIGNATURE-----\n\nnot base64!\n-----END PGP SIGNATURE-----\n"))
		if _, err := provenance.VerifyPinned(raw, pinned); err == nil || !strings.Contains(err.Error(), "OpenPGP signature") || strings.Contains(err.Error(), "unpinned") {
			t.Fatalf("VerifyPinned(no armor) = %v, want a decode failure", err)
		}
	})
	t.Run("a body that is armor of no signature", func(t *testing.T) {
		raw := provenance.CommitSignedWith(t, []byte(provenance.PGPArmor))
		if _, err := provenance.VerifyPinned(raw, pinned); err == nil || strings.Contains(err.Error(), "unpinned") {
			t.Fatalf("VerifyPinned(junk packets) = %v, want a parse failure", err)
		}
	})
}

// The signature verifies the raw payload and nothing near it: any
// object whose payload differs from the signed one by one byte fails
// (REQ-verify-pinned-key, REQ-verify-raw-bytes).
func TestVerifyPinnedOpenPGPProperty(t *testing.T) {
	key := provtest.NewOpenPGPKey(t)
	pinned := pinnedOpenPGP(t, key.Public(t))
	rapid.Check(t, func(rt *rapid.T) {
		var b bytes.Buffer
		b.WriteString("object " + rapid.StringMatching(`[0-9a-f]{40}`).Draw(rt, "object") + "\n")
		b.WriteString("type commit\ntag v" + rapid.StringMatching(`[0-9]{1,3}`).Draw(rt, "v") + "\n")
		b.WriteString("tagger T <t@x.invalid> 1700000000 +0000\n\n")
		for i, n := 0, rapid.IntRange(1, 3).Draw(rt, "lines"); i < n; i++ {
			b.WriteString(rapid.StringMatching(`[A-Za-z0-9 ]{0,40}`).Draw(rt, "msg") + "\n")
		}
		payload := b.Bytes()
		raw := key.SignedTag(t, payload, provtest.OpenPGPOptions{})
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: raw}, pinned); err != nil {
			t.Fatalf("VerifyPinned = %v, want nil\n%s", err, raw)
		}
		i := bytes.Index(payload, []byte("\n\n")) + 2
		if i >= len(payload)-1 {
			return
		}
		at := rapid.IntRange(i, len(payload)-2).Draw(rt, "at")
		if payload[at] == '\n' {
			return
		}
		flipped := append([]byte(nil), raw...)
		flipped[at] = 'A' + byte((int(payload[at])-'A'+1)%26)
		if _, err := provenance.VerifyPinned(provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: flipped}, pinned); err == nil ||
			!strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("VerifyPinned(flipped) = %v, want does-not-verify", err)
		}
	})
}

// A pinned OpenPGP key is one armored public key block
// (REQ-verify-pinned-key).
func TestParsePinnedKeyOpenPGP(t *testing.T) {
	key := provtest.NewOpenPGPKey(t)
	sub := provtest.NewOpenPGPKey(t).WithSigningSubkey(t)
	for _, tt := range []struct {
		name  string
		block string
		want  string
	}{
		{"a public key block", key.Public(t), ""},
		{"a key with a signing subkey", sub.Public(t), ""},
		{"a block with a trailing newline", key.Public(t) + "\n", ""},
		{"two keys in one block", provtest.PublicKeyBlock(t, key, sub), "2 keys in the block"},
		{"two blocks", key.Public(t) + sub.Public(t), "more than one armor header line"},
		{"a block with a leading newline", "\n" + key.Public(t), ""},
		{"bytes after the block", key.Public(t) + "x\n", "beside its armored block"},
		{"a private key", key.Private(t), "private key"},
		{"a private key under a public block's label", key.PrivateUnderPublicLabel(t), "private key"},
		{"private subkeys under a public block's label", sub.SecretSubkeysUnderPublicLabel(t), "private subkey"},
		{"a bare primary packet before a key", key.BarePrimaryThen(t, sub), "2 keys in the block"},
		{"a bare primary packet after a key", key.ThenBarePrimary(t, sub), "2 keys in the block"},
		{"a block opening with a subkey", sub.SubkeyFirst(t), "first packet is no primary key"},
		{"a block with CRLF line ends", strings.ReplaceAll(key.Public(t), "\n", "\r\n"), ""},
		{"a certification by a third party under an algorithm the reader lacks", key.CertifiedByUnknownAlgorithm(t, sub), ""},
		{"a certification by a third party of a version the reader lacks", key.CertifiedByUnknownVersion(t, sub), ""},
		{"a subkey binding in a form the reader lacks", sub.WithUnreadableBinding(t), "unsupported"},
		{"a block with a bad checksum", provtest.WithBadChecksum(t, key.Public(t)), ""},
		{"a body line with a trailing blank", provtest.BlankEdge(t, key.Public(t), "trailing"), "blank edge"},
		{"an indented footer line before the footer", provtest.BlankEdge(t, key.Public(t), "footer"), "blank edge"},
		{"an indented checksum line before the footer", provtest.BlankEdge(t, key.Public(t), "checksum"), "blank edge"},
		{"a junk line among the armor headers before an indented header line", provtest.JunkHeader(t, key.Public(t)), "no armor header line"},
		{"a header line with a late colon before an indented header line with one", provtest.LateColonHeader(t, key.Public(t)), "second armor header line"},
		{"a signature block", string(key.SignatureOver(t, []byte("x"), provtest.OpenPGPOptions{})), `labelled "PGP SIGNATURE"`},
		{"text", "not a key", "does not begin with an armor header line"},
		{"empty", "", "does not begin with an armor header line"},
		{"an SSH key line", provtest.NewSSHKey(t).Public(), "does not begin with an armor header line"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k, err := provenance.ParsePinnedKey(provenance.OpenPGP, tt.block)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("ParsePinnedKey = %v, want %q", err, tt.want)
				}
				return
			}
			if err != nil || k.Kind() != provenance.OpenPGP || len(k.Fingerprint()) != 40 || strings.ToUpper(k.Fingerprint()) != k.Fingerprint() {
				t.Fatalf("ParsePinnedKey = %+v, %v", k, err)
			}
		})
	}
}
