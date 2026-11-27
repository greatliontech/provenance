package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestLoadTrustedRoot(t *testing.T) {
	t.Run("happy: digest pins the exact on-disk bytes", func(t *testing.T) {
		const path = "testdata/gitsign-fixture-trusted-root.json"
		got, err := LoadTrustedRoot(path)
		if err != nil {
			t.Fatalf("LoadTrustedRoot: %v", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		want := "sha256:" + hex.EncodeToString(sum[:])
		if got.Digest() != want {
			t.Fatalf("Digest = %q, want %q (sha256 of raw file bytes)", got.Digest(), want)
		}
		parsed, err := ParseTrustedRoot(raw)
		if err != nil {
			t.Fatalf("ParseTrustedRoot: %v", err)
		}
		if parsed.Digest() != want {
			t.Fatalf("ParseTrustedRoot digest = %q, want %q", parsed.Digest(), want)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, err := LoadTrustedRoot("testdata/does-not-exist.json")
		if err == nil || !strings.Contains(err.Error(), "read trusted root") {
			t.Fatalf("LoadTrustedRoot = %v, want read error", err)
		}
	})

	t.Run("malformed JSON", func(t *testing.T) {
		_, err := LoadTrustedRoot("testdata/malformed-trusted-root.json")
		if err == nil || !strings.Contains(err.Error(), "parse trusted root") {
			t.Fatalf("LoadTrustedRoot = %v, want parse error", err)
		}
	})

	t.Run("unsupported media type", func(t *testing.T) {
		_, err := ParseTrustedRoot([]byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.9"}`))
		if err == nil || !strings.Contains(err.Error(), "unsupported media type") {
			t.Fatalf("ParseTrustedRoot = %v, want media-type error", err)
		}
	})
}

func TestVerifyFulcioChain(t *testing.T) {
	t.Run("happy: chains a real Fulcio leaf through its authority", func(t *testing.T) {
		vs := newVirtualCA(t)
		tr, err := ParseTrustedRoot(vs.trustedRootBytes(t))
		if err != nil {
			t.Fatalf("ParseTrustedRoot: %v", err)
		}
		leaf, _ := vs.generateLeafCert(t, "a@b.com", "https://accounts.google.com")
		if err := tr.verifyFulcioChain(leaf, nil); err != nil {
			t.Fatalf("verifyFulcioChain = %v, want valid chain", err)
		}
	})

	t.Run("trusted root with no Fulcio CAs is rejected", func(t *testing.T) {
		tr := &TrustedRoot{initialized: true}
		if err := tr.verifyFulcioChain(nil, nil); err == nil ||
			!strings.Contains(err.Error(), "no Fulcio certificate authorities") {
			t.Fatalf("verifyFulcioChain = %v, want no-Fulcio-CA error", err)
		}
	})

	t.Run("fulcio CAs carrying no root certificate are rejected", func(t *testing.T) {
		tr := &TrustedRoot{initialized: true, certificateAuthorities: []fulcioAuthority{{}}}
		if err := tr.verifyFulcioChain(nil, nil); err == nil ||
			!strings.Contains(err.Error(), "no usable Fulcio root certificates") {
			t.Fatalf("verifyFulcioChain = %v, want no-usable-roots error", err)
		}
	})
}
