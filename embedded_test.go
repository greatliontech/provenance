package provenance

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestHasEmbeddedRekor(t *testing.T) {
	t.Run("true: real rekorMode=offline fixture has the embedded entry", func(t *testing.T) {
		raw, _ := loadEmbeddedFixture(t)
		got, err := HasEmbeddedRekor(Object{Kind: Commit, Format: SHA1, Raw: raw})
		if err != nil {
			t.Fatalf("HasEmbeddedRekor = %v, want nil", err)
		}
		if !got {
			t.Fatal("HasEmbeddedRekor = false, want true for the embedded-path fixture")
		}
	})

	t.Run("false: a default-mode signed commit embeds no Rekor attribute", func(t *testing.T) {
		vs := newVirtualCA(t)
		leaf, key := vs.generateLeafCert(t, testSubject, testIssuer)
		payload := minimalCommitPayload()
		sig := detachedCMS(t, payload, []*x509.Certificate{leaf}, key)
		raw := joinCommitRaw(payload, sig, nil)
		got, err := HasEmbeddedRekor(Object{Kind: Commit, Format: SHA1, Raw: raw})
		if err != nil {
			t.Fatalf("HasEmbeddedRekor = %v, want nil", err)
		}
		if got {
			t.Fatal("HasEmbeddedRekor = true, want false for a default-mode (no embedded proof) commit")
		}
	})

	t.Run("error: unsigned commit fails closed", func(t *testing.T) {
		if _, err := HasEmbeddedRekor(Object{Kind: Commit, Format: SHA1, Raw: minimalCommitPayload()}); err == nil ||
			!strings.Contains(err.Error(), "not signed") {
			t.Fatalf("HasEmbeddedRekor = %v, want not-signed error", err)
		}
	})

	t.Run("error: invalid object descriptor fails closed", func(t *testing.T) {
		if _, err := HasEmbeddedRekor(Object{Kind: "blob", Format: SHA1, Raw: minimalCommitPayload()}); err == nil ||
			!strings.Contains(err.Error(), "unknown object kind") {
			t.Fatalf("HasEmbeddedRekor = %v, want unknown-kind error", err)
		}
	})

	t.Run("error: malformed CMS signature fails closed, never answers false", func(t *testing.T) {
		badSig := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: []byte("not DER")})
		raw := joinCommitRaw(minimalCommitPayload(), badSig, nil)
		if _, err := HasEmbeddedRekor(Object{Kind: Commit, Format: SHA1, Raw: raw}); err == nil ||
			!strings.Contains(err.Error(), "parse CMS") {
			t.Fatalf("HasEmbeddedRekor = %v, want parse-CMS error", err)
		}
	})

	t.Run("error: duplicate or non-octet-string embedded Rekor attribute fails closed", func(t *testing.T) {
		vs := newVirtualCA(t)
		leaf, key := vs.generateLeafCert(t, testSubject, testIssuer)
		payload := minimalCommitPayload()

		intAttr := makeCMSAttribute(t, oidRekorTransparencyLogEntry(), 42)
		badDER := signDetachedCMSDER(t, payload, []*x509.Certificate{leaf}, key, []cmsAttribute{intAttr})
		badPEM := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: badDER})
		if got, err := HasEmbeddedRekor(Object{Kind: Commit, Format: SHA1, Raw: joinCommitRaw(payload, badPEM, nil)}); err == nil || got {
			t.Fatalf("HasEmbeddedRekor(non-octet-string attr) = (%v, %v), want (false, err)", got, err)
		}

		octAttr := makeCMSAttribute(t, oidRekorTransparencyLogEntry(), []byte("x"))
		dupDER := signDetachedCMSDER(t, payload, []*x509.Certificate{leaf}, key, []cmsAttribute{octAttr, octAttr})
		dupPEM := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: dupDER})
		if got, err := HasEmbeddedRekor(Object{Kind: Commit, Format: SHA1, Raw: joinCommitRaw(payload, dupPEM, nil)}); err == nil || got {
			t.Fatalf("HasEmbeddedRekor(duplicate attr) = (%v, %v), want (false, err)", got, err)
		}
	})
}
