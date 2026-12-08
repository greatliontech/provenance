package provenance_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/greatliontech/provenance"
	"github.com/greatliontech/provenance/provtest"
	"pgregory.net/rapid"
)

// The image fixtures are provtest's synthetic sigstore, cosign's
// shapes built from cosign's constants, and the captured vectors
// under testdata, which prove the shapes against bytes cosign wrote
// (TestVerifyImageCapturedVectors).

const (
	imageIdentity = "signer@example.com"
	imageIssuer   = "https://accounts.example.com"
	imageDigest   = "sha256:8d1b7cf2f8a1f2a1e1c4b5d0a2f2e8e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5"
)

func imagePolicy() provenance.Identity {
	return provenance.Identity{Issuer: imageIssuer, Subject: imageIdentity}
}

// A bundle cosign's default sign writes verifies: the identity, the
// leaf fingerprint, the root's digest, the digest verified, the entry's
// index and its integrated time as the signed time.
func TestVerifyImageBundle(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	// A time not now, within the leaf's window, so the entry's time
	// is what the option named and not the builder's clock.
	at := time.Now().Add(-30 * time.Second).Truncate(time.Second)
	b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{Entry: provtest.EntryOptions{IntegratedAt: at}})
	vi, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), tr)
	if err != nil {
		t.Fatalf("provenance.VerifyImage: %v", err)
	}
	if vi.Subject != imageIdentity || vi.Issuer != imageIssuer || vi.Digest != imageDigest || vi.TrustedRootDigest != tr.Digest() {
		t.Fatalf("verified identity = %+v", vi)
	}
	if vi.RekorIntegratedTime != at.Unix() || vi.RekorLogIndex != 1 {
		t.Fatalf("signed time %d (want %d), log index %d", vi.RekorIntegratedTime, at.Unix(), vi.RekorLogIndex)
	}
	if !strings.HasPrefix(vi.CertFingerprint, "sha256:") {
		t.Fatalf("fingerprint %q", vi.CertFingerprint)
	}
	// The pointer form is the same carrier.
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, &b, imagePolicy(), tr); err != nil {
		t.Fatalf("pointer carrier: %v", err)
	}
}

// A bundle's entry is judged under its checkpoint: one another log's
// key signed, over the very same tree, fails, the entry's log being
// the pinned one (REQ-image-offline-verification).
func TestVerifyImageCheckpoint(t *testing.T) {
	s := provtest.New(t)
	b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{Entry: provtest.EntryOptions{CheckpointBy: provtest.New(t)}})
	_, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), s.TrustedRoot())
	if err == nil || !strings.Contains(err.Error(), "checkpoint") {
		t.Fatalf("a checkpoint another log signed: %v", err)
	}
	// One the log signed over another tree state names a size the
	// proof does not: the verifier's own checks pass it, the rule here
	// does not.
	b = s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{Entry: provtest.EntryOptions{CheckpointSize: 3}})
	_, err = provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), s.TrustedRoot())
	if err == nil || !strings.Contains(err.Error(), "names a tree of 3, the inclusion proof 2") {
		t.Fatalf("a checkpoint over another size: %v", err)
	}
}

// A simple-signing envelope cosign's legacy sign writes verifies, with
// or without its chain annotation and its timestamp, the Rekor
// bundle's integrated time being the signed time and its index the
// entry's.
func TestVerifyImageEnvelope(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	at := time.Now().Truncate(time.Second)
	for name, o := range map[string]provtest.EnvelopeOptions{
		"bare":            {IntegratedAt: at},
		"chain":           {IntegratedAt: at, WithChain: true},
		"timestamp":       {IntegratedAt: at, Timestamp: true},
		"chain+timestamp": {IntegratedAt: at, WithChain: true, Timestamp: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, o)
			vi, err := provenance.VerifyImage(context.Background(), imageDigest, e, imagePolicy(), tr)
			if err != nil {
				t.Fatalf("provenance.VerifyImage: %v", err)
			}
			if vi.Subject != imageIdentity || vi.Issuer != imageIssuer || vi.Digest != imageDigest || vi.RekorLogIndex != 7 || vi.RekorIntegratedTime != at.Unix() {
				t.Fatalf("verified identity = %+v", vi)
			}
		})
	}
}

// The digest in hand must be the digest the signed content names:
// another digest, or a case-different spelling of the algorithm, fails
// on both carriers, and a differently cased hex of the same digest
// passes as decoded bytes.
func TestVerifyImageDigestBinding(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	other := "sha256:" + strings.Repeat("ab", 32)
	b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{})
	e := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{})
	for name, c := range map[string]provenance.ImageCarrier{"bundle": b, "envelope": e} {
		if _, err := provenance.VerifyImage(context.Background(), other, c, imagePolicy(), tr); err == nil {
			t.Errorf("%s: another digest verified", name)
		}
		if _, err := provenance.VerifyImage(context.Background(), "SHA256:"+strings.TrimPrefix(imageDigest, "sha256:"), c, imagePolicy(), tr); err == nil {
			t.Errorf("%s: another algorithm spelling verified", name)
		}
		upper := "sha256:" + strings.ToUpper(strings.TrimPrefix(imageDigest, "sha256:"))
		if vi, err := provenance.VerifyImage(context.Background(), upper, c, imagePolicy(), tr); err != nil || vi.Digest != imageDigest {
			t.Errorf("%s: the same digest in upper-case hex: %v %+v", name, err, vi)
		}
	}
	// An envelope naming another digest than the one it is judged for,
	// its own signature intact.
	e2 := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{NamedDigest: other})
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, e2, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "not the digest in hand") {
		t.Errorf("a payload naming another digest: %v", err)
	}
}

// The identity must match on both axes; a mismatch fails after the
// carrier verified.
func TestVerifyImageIdentityMismatch(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{})
	e := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{})
	for name, c := range map[string]provenance.ImageCarrier{"bundle": b, "envelope": e} {
		if _, err := provenance.VerifyImage(context.Background(), imageDigest, c, provenance.Identity{Issuer: imageIssuer, Subject: "other@example.com"}, tr); !errors.Is(err, provenance.ErrIdentityMismatch) {
			t.Errorf("%s: subject mismatch: %v", name, err)
		}
		if _, err := provenance.VerifyImage(context.Background(), imageDigest, c, provenance.Identity{Issuer: "https://other.example.com", Subject: imageIdentity}, tr); !errors.Is(err, provenance.ErrIdentityMismatch) {
			t.Errorf("%s: issuer mismatch: %v", name, err)
		}
	}
}

// The signed time: a Rekor v1 entry (signed entry timestamp) needs no
// timestamp; a Rekor v2-like entry (inclusion proof, no entry
// timestamp) takes its time from a timestamp and fails without one; a
// timestamp with no entry is not a carrier; a timestamp no pinned
// authority verifies fails the carrier even where the entry alone
// would supply the time.
func TestVerifyImageSignedTime(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	foreign := provtest.New(t)
	at := time.Now().Truncate(time.Second)
	tsaAt := at.Add(45 * time.Second)
	cases := []struct {
		name string
		opts provtest.BundleOptions
		ok   bool
		want string
	}{
		{"v1 entry, no timestamp", provtest.BundleOptions{NoTimestamp: true, Entry: provtest.EntryOptions{IntegratedAt: at}}, true, ""},
		{"v2 entry with timestamp", provtest.BundleOptions{NoPromise: true, TimestampAt: tsaAt, Entry: provtest.EntryOptions{IntegratedAt: at}}, true, ""},
		{"v2 entry without timestamp", provtest.BundleOptions{NoPromise: true, NoTimestamp: true}, false, "timestamp"},
		{"timestamp without entry", provtest.BundleOptions{NoEntry: true}, false, "not one: not this carrier"},
		{"foreign timestamp beside a v1 entry", provtest.BundleOptions{TimestampBy: foreign, Entry: provtest.EntryOptions{IntegratedAt: at}}, false, "no pinned authority"},
		{"a foreign timestamp beside a pinned one", provtest.BundleOptions{ExtraTimestampBy: foreign, Entry: provtest.EntryOptions{IntegratedAt: at}}, false, "no pinned authority"},
		{"two timestamps from the pinned authority", provtest.BundleOptions{ExtraTimestampBy: s, Entry: provtest.EntryOptions{IntegratedAt: at}}, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, c.opts)
			vi, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), tr)
			if c.ok {
				if err != nil {
					t.Fatalf("provenance.VerifyImage: %v", err)
				}
				if c.opts.NoPromise {
					// The time must come from the signed RFC 3161 timestamp,
					// never the unsigned integrated time the entry asserts.
					if vi.RekorIntegratedTime != tsaAt.Unix() {
						t.Fatalf("signed time %d, want TSA timestamp %d (unsigned integrated time was %d)", vi.RekorIntegratedTime, tsaAt.Unix(), at.Unix())
					}
				} else if vi.RekorIntegratedTime != at.Unix() {
					t.Fatalf("signed time %d, want the entry's %d", vi.RekorIntegratedTime, at.Unix())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("provenance.VerifyImage = %v, want a failure naming %q", err, c.want)
			}
		})
	}
	// The envelope: a Rekor bundle is required; a foreign timestamp
	// beside it fails.
	e := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{NoRekorBundle: true})
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, e, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "not this carrier") {
		t.Errorf("an envelope without a Rekor bundle: %v", err)
	}
	e = s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{Timestamp: true, TimestampBy: foreign})
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, e, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "no pinned authority") {
		t.Errorf("an envelope with a foreign Timestamp: %v", err)
	}
	// An envelope carrying a TSA timestamp minted outside the Fulcio leaf's 10-minute validity fails closed.
	lateEnvelope := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{IntegratedAt: at})
	lateSig, err := json.Marshal(map[string][]byte{"SignedRFC3161Timestamp": s.TimestampResponse(t, mustBase64(t, lateEnvelope.Signature), at.Add(30*time.Minute))})
	if err != nil {
		t.Fatal(err)
	}
	lateEnvelope.RFC3161Timestamp = string(lateSig)
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, lateEnvelope, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "at the signed time") {
		t.Errorf("an envelope whose RFC 3161 timestamp lies past leaf expiry: %v", err)
	}
}

// The carrier's shape is exact: a bundle of another version, one with
// two signatures, one under another predicate, and one signed by a
// leaf the pinned root does not chain fail; an envelope whose Rekor
// bundle names a log the root does not know fails.
func TestVerifyImageCarrierShape(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	foreign := provtest.New(t)
	for name, o := range map[string]provtest.BundleOptions{
		"another version": {MediaType: "application/vnd.dev.sigstore.bundle.v0.2+json"},
		"two signatures":  {TwoSignatures: true},
		"other predicate": {Predicate: "https://slsa.dev/provenance/v1"},
	} {
		b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, o)
		if _, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), tr); err == nil {
			t.Errorf("%s verified", name)
		}
	}
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, foreign.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{}), imagePolicy(), tr); err == nil {
		t.Error("a bundle from a foreign sigstore verified")
	}
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, foreign.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{}), imagePolicy(), tr); err == nil {
		t.Error("an envelope from a foreign sigstore verified")
	}
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, provenance.SigstoreBundle{JSON: []byte("{")}, imagePolicy(), tr); err == nil {
		t.Error("a malformed bundle verified")
	}
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, nil, imagePolicy(), tr); err == nil {
		t.Error("a nil carrier verified")
	}
	// A nil pointer to either shape is an error, never a dereference.
	var nb *provenance.SigstoreBundle
	var ne *provenance.SimpleSigningEnvelope
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, nb, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "nil image carrier") {
		t.Errorf("a nil bundle pointer: %v", err)
	}
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, ne, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "nil image carrier") {
		t.Errorf("a nil envelope pointer: %v", err)
	}
	if _, err := provenance.HasImageTime(nb); err == nil {
		t.Error("a nil bundle pointer answered")
	}
	// Two entries are not the carrier; a payload without the in-band
	// marker is not one either; a chain that is not PEM fails.
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{TwoEntries: true}), imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "not one") {
		t.Errorf("a bundle with two entries: %v", err)
	}
	unmarked := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{PayloadType: "something else"})
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, unmarked, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "payload type") {
		t.Errorf("a payload without the marker: %v", err)
	}
	badChain := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{})
	badChain.Chain = "not pem"
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, badChain, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Errorf("a chain that is not PEM: %v", err)
	}
	if _, err := provenance.VerifyImage(context.Background(), "sha256", s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{}), imagePolicy(), tr); err == nil {
		t.Error("a digest without hex verified")
	}
}

// The envelope's signature and entry body are bound: a signature over
// other bytes, or a Rekor bundle whose entry timestamp signed another
// body, fails.
func TestVerifyImageEnvelopeBinding(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	e := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{})
	tampered := e
	tampered.Payload = append([]byte{}, e.Payload...)
	tampered.Payload[len(tampered.Payload)-2] ^= 1
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, tampered, imagePolicy(), tr); err == nil {
		t.Error("a tampered payload verified")
	}
	other := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{})
	swapped := e
	swapped.RekorBundle = other.RekorBundle // an entry timestamp over another signature's body
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, swapped, imagePolicy(), tr); err == nil || !strings.Contains(err.Error(), "signed entry timestamp") {
		t.Errorf("a Rekor bundle over another body: %v", err)
	}
}

// A log key valid only outside the signed time is refused: the root's
// validity window binds the entry's key at its integrated time.
func TestVerifyImageLogKeyValidity(t *testing.T) {
	s := provtest.New(t)
	logs := s.RekorLogs(t)
	for _, l := range logs {
		l.ValidityPeriodStart = time.Now().Add(-48 * time.Hour)
		l.ValidityPeriodEnd = time.Now().Add(-24 * time.Hour)
	}
	pinned := s.TrustedRootWithRekorLogs(t, logs)
	e := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{})
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, e, imagePolicy(), pinned); err == nil {
		t.Error("an envelope whose log key is outside its validity at the signed time verified")
	}
	b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{NoTimestamp: true})
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), pinned); err == nil {
		t.Error("a bundle whose log key is outside its validity at the signed time verified")
	}
	// A promise-less entry, its time a timestamp's: the log key is
	// judged at that time all the same.
	v2 := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{NoPromise: true})
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, v2, imagePolicy(), pinned); err == nil || !strings.Contains(err.Error(), "not valid at the signed time") {
		t.Errorf("a promise-less entry whose log key is outside its validity at the signed time: %v", err)
	}
	// A root stating no validity start for the log key refuses both
	// entry kinds alike, as the client library's own rule does.
	open := s.RekorLogs(t)
	for _, l := range open {
		l.ValidityPeriodStart = time.Time{}
		l.ValidityPeriodEnd = time.Time{}
	}
	noStart := s.TrustedRootWithRekorLogs(t, open)
	for name, c := range map[string]provenance.ImageCarrier{"v1": b, "v2": v2} {
		if _, err := provenance.VerifyImage(context.Background(), imageDigest, c, imagePolicy(), noStart); err == nil {
			t.Errorf("%s: a log key with no validity start verified", name)
		}
	}
}

// The image path runs with no network: a carrier of either shape
// verifies while every round trip is refused (REQ-verify-offline).
func TestVerifyImageUsesNoNetwork(t *testing.T) {
	s := provtest.New(t)
	provtest.RefuseNetwork(t)
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{}), imagePolicy(), s.TrustedRoot()); err != nil {
		t.Fatalf("bundle: %v", err)
	}
	if _, err := provenance.VerifyImage(context.Background(), imageDigest, s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{Timestamp: true, WithChain: true}), imagePolicy(), s.TrustedRoot()); err != nil {
		t.Fatalf("envelope: %v", err)
	}
}

// Detection reports the material a signed time would come from,
// verifying nothing: a foreign sigstore's carrier still reports it,
// a carrier without it reports false, and a non-carrier errors.
func TestHasImageTime(t *testing.T) {
	s := provtest.New(t)
	for name, c := range map[string]struct {
		carrier provenance.ImageCarrier
		want    bool
	}{
		"bundle with entry":          {s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{NoTimestamp: true}), true},
		"bundle with timestamp only": {s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{NoEntry: true}), true},
		"bundle with v2 entry alone": {s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{NoPromise: true, NoTimestamp: true}), false},
		"envelope with rekor bundle": {s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{}), true},
		"envelope with timestamp":    {s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{NoRekorBundle: true, Timestamp: true}), true},
		"envelope bare":              {s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{NoRekorBundle: true}), false},
	} {
		got, err := provenance.HasImageTime(c.carrier)
		if err != nil || got != c.want {
			t.Errorf("%s: provenance.HasImageTime = %v, %v; want %v", name, got, err, c.want)
		}
	}
	if _, err := provenance.HasImageTime(provenance.SigstoreBundle{JSON: []byte("nope")}); err == nil {
		t.Error("a malformed bundle answered")
	}
	if _, err := provenance.HasImageTime(provenance.SimpleSigningEnvelope{}); err == nil {
		t.Error("an empty envelope answered")
	}
	if _, err := provenance.HasImageTime(nil); err == nil {
		t.Error("a nil carrier answered")
	}
}

// The captured vectors: two images cosign v3.1.3+dirty signed keyless
// twice each (testdata/NOTICE.md) — the first's bundle entry in the
// Rekor v1 log, the second's in the Rekor v2 log — their bundle
// referrers and legacy simple-signing layers as the registry served
// them, verified against the trusted root in force at signing: the
// identity, the digest, each entry's index and the signed time — a
// v1 entry's integrated time (its timestamp names the same second,
// so which source the time is taken from is the synthetic suite's
// to pin), a v2 entry's the timestamp's, the entry having none —
// and the leaf's fingerprint as the sha256 of the carrier's
// certificate.
func TestVerifyImageCapturedVectors(t *testing.T) {
	const (
		identity = "nikolas@greatlion.tech"
		issuer   = "https://accounts.google.com"
		rootDig  = "sha256:6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"
	)
	tr, err := provenance.LoadTrustedRoot("testdata/cosign-fixture-trusted-root.json")
	if err != nil {
		t.Fatal(err)
	}
	if tr.Digest() != rootDig {
		t.Fatalf("trusted root digest %s, want %s", tr.Digest(), rootDig)
	}
	envelopeOf := func(stem string) provenance.SimpleSigningEnvelope {
		var manifest struct {
			Layers []struct {
				MediaType   string            `json:"mediaType"`
				Annotations map[string]string `json:"annotations"`
			} `json:"layers"`
		}
		if err := json.Unmarshal(fixtureBytes(t, "testdata/"+stem+"-envelope-manifest.json"), &manifest); err != nil {
			t.Fatal(err)
		}
		if len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != "application/vnd.dev.cosign.simplesigning.v1+json" {
			t.Fatalf("envelope manifest layers = %+v", manifest.Layers)
		}
		a := manifest.Layers[0].Annotations
		return provenance.SimpleSigningEnvelope{
			Payload:          fixtureBytes(t, "testdata/"+stem+"-envelope-payload.json"),
			Signature:        a["dev.cosignproject.cosign/signature"],
			Certificate:      a["dev.sigstore.cosign/certificate"],
			Chain:            a["dev.sigstore.cosign/chain"],
			RekorBundle:      a["dev.sigstore.cosign/bundle"],
			RFC3161Timestamp: a["dev.sigstore.cosign/rfc3161timestamp"],
		}
	}
	policy := provenance.Identity{Subject: identity, Issuer: issuer}
	for _, tt := range []struct {
		name        string
		digest      string
		carrier     provenance.ImageCarrier
		index, time int64
		fingerprint string
	}{
		{"the first image's bundle referrer, a Rekor v1 entry", "sha256:facb5564762d06aa0d30bba81be04b6d078cd289cb861e864dafd36a85322f28",
			provenance.SigstoreBundle{JSON: fixtureBytes(t, "testdata/cosign-fixture-bundle.json")},
			2940469140, 1790262766, "sha256:40c28d9006125604ab5a21be1231899c454653877418fc66a721ff21358bdd5c"},
		{"the first image's legacy envelope", "sha256:facb5564762d06aa0d30bba81be04b6d078cd289cb861e864dafd36a85322f28",
			envelopeOf("cosign-fixture"),
			2940477984, 1790262794, "sha256:9196a33ad6d2f0e231a3a3449c981bb18170e24b5b48ad78e7107a2f265313a3"},
		{"the second image's bundle referrer, a Rekor v2 entry", "sha256:4818f02852957cd2e54cd1f6d6303e96792add0a0694049202551205d439a03d",
			provenance.SigstoreBundle{JSON: fixtureBytes(t, "testdata/cosign-fixture-v2-bundle.json")},
			123822350, time.Date(2026, 9, 24, 15, 53, 44, 0, time.UTC).Unix(), "sha256:35f1107ff0a1ea1cad4ad7bba2c26bfebdc3d1177266663d4f2f35c3bd2e1f8e"},
		{"the second image's legacy envelope", "sha256:4818f02852957cd2e54cd1f6d6303e96792add0a0694049202551205d439a03d",
			envelopeOf("cosign-fixture-v2"),
			2941115595, 1790265244, "sha256:08f2e4da0d888cd9149514c6915b23bbccaa4103a1a4b364d82d64b4c14a0f64"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			vi, err := provenance.VerifyImage(context.Background(), tt.digest, tt.carrier, policy, tr)
			if err != nil {
				t.Fatalf("provenance.VerifyImage: %v", err)
			}
			want := &provenance.VerifiedIdentity{Subject: identity, Issuer: issuer, CertFingerprint: tt.fingerprint,
				RekorLogIndex: tt.index, RekorIntegratedTime: tt.time, TrustedRootDigest: rootDig, Digest: tt.digest}
			if *vi != *want {
				t.Fatalf("verified identity\n got %+v\nwant %+v", vi, want)
			}
			if _, err := provenance.VerifyImage(context.Background(), tt.digest, tt.carrier, provenance.Identity{Subject: "other@greatlion.tech", Issuer: issuer}, tr); err == nil {
				t.Fatal("another subject verified")
			}
			other := "sha256:" + strings.Repeat("ab", 32)
			if _, err := provenance.VerifyImage(context.Background(), other, tt.carrier, policy, tr); err == nil {
				t.Fatal("another digest verified")
			}
		})
	}
}

func fixtureBytes(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustBase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestVerifyImageDigestBindingProperty proves REQ-image-digest-binding
// across both carrier shapes and arbitrary digests: a carrier verifies
// iff the digest in hand has the exact algorithm string and decoded
// digest bytes signed by the carrier.
func TestVerifyImageDigestBindingProperty(t *testing.T) {
	s := provtest.New(t)
	tr := s.TrustedRoot()
	rapid.Check(t, func(rt *rapid.T) {
		alg := rapid.SampledFrom([]string{"sha256", "sha384", "sha512"}).Draw(rt, "alg")
		size := 32
		switch alg {
		case "sha384":
			size = 48
		case "sha512":
			size = 64
		}
		rawBytes := rapid.SliceOfN(rapid.Byte(), size, size).Draw(rt, "digestBytes")
		hexLower := hex.EncodeToString(rawBytes)
		signedDigest := alg + ":" + hexLower
		useBundle := rapid.Bool().Draw(rt, "useBundle")
		var c provenance.ImageCarrier
		if useBundle {
			c = s.Bundle(t, signedDigest, imageIdentity, imageIssuer, provtest.BundleOptions{})
		} else {
			c = s.Envelope(t, signedDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{})
		}

		// Case-varied hex of the exact digest bytes succeeds and reports the canonical lowercase digest.
		mixedHex := strings.ToUpper(hexLower[:8]) + hexLower[8:]
		handDigest := alg + ":" + mixedHex
		vi, err := provenance.VerifyImage(context.Background(), handDigest, c, imagePolicy(), tr)
		if err != nil || vi.Digest != signedDigest {
			t.Fatalf("same decoded bytes failed: vi=%+v err=%v", vi, err)
		}

		// Mutated byte in digest fails closed.
		pos := rapid.IntRange(0, size-1).Draw(rt, "flipPos")
		mutBytes := append([]byte(nil), rawBytes...)
		mutBytes[pos] ^= 0x01
		if _, err := provenance.VerifyImage(context.Background(), alg+":"+hex.EncodeToString(mutBytes), c, imagePolicy(), tr); err == nil {
			t.Fatal("mutated digest verified")
		}

		// Case-varied algorithm fails closed.
		if _, err := provenance.VerifyImage(context.Background(), strings.ToUpper(alg)+":"+hexLower, c, imagePolicy(), tr); err == nil {
			t.Fatal("uppercase algorithm verified")
		}
	})
}

// TestVerifyImageTimeSourceProperty proves REQ-image-time-source across
// Rekor v1/v2 bundle and envelope shapes, signed timestamps, and
// foreign timestamp injection.
func TestVerifyImageTimeSourceProperty(t *testing.T) {
	s := provtest.New(t)
	foreign := provtest.New(t)
	tr := s.TrustedRoot()
	rapid.Check(t, func(rt *rapid.T) {
		now := time.Now().Truncate(time.Second)
		secOffset := rapid.IntRange(-45, 300).Draw(rt, "secOffset")
		at := now.Add(time.Duration(secOffset) * time.Second)

		switch rapid.IntRange(0, 4).Draw(rt, "shape") {
		case 0: // Rekor v1 bundle without RFC 3161 timestamp => signed time is entry's integratedTime
			b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{
				NoTimestamp: true,
				Entry:       provtest.EntryOptions{IntegratedAt: at},
			})
			vi, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), tr)
			if err != nil || vi.RekorIntegratedTime != at.Unix() {
				t.Fatalf("v1 bundle signed time = (%+v, %v), want %d", vi, err, at.Unix())
			}
		case 1: // Rekor v2-style promise-less bundle WITH RFC 3161 timestamp => signed time is TSA genTime, not unsigned integratedTime
			tsaOffset := rapid.IntRange(-45, 300).Filter(func(v int) bool { return v != secOffset }).Draw(rt, "tsaOffset")
			tsaAt := now.Add(time.Duration(tsaOffset) * time.Second)
			b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{
				NoPromise:   true,
				TimestampAt: tsaAt,
				Entry:       provtest.EntryOptions{IntegratedAt: at},
			})
			vi, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), tr)
			if err != nil || vi.RekorIntegratedTime != tsaAt.Unix() {
				t.Fatalf("v2 bundle with timestamp = (%+v, %v), want TSA time %d (entry time %d)", vi, err, tsaAt.Unix(), at.Unix())
			}
		case 2: // Rekor v2-style promise-less bundle WITHOUT RFC 3161 timestamp => fails closed
			b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{
				NoPromise:   true,
				NoTimestamp: true,
				Entry:       provtest.EntryOptions{IntegratedAt: at},
			})
			if _, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), tr); err == nil {
				t.Fatal("promise-less bundle without timestamp verified")
			}
		case 3: // Valid v1 bundle carrying an additional unverified foreign timestamp => fails closed
			b := s.Bundle(t, imageDigest, imageIdentity, imageIssuer, provtest.BundleOptions{
				ExtraTimestampBy: foreign,
				Entry:            provtest.EntryOptions{IntegratedAt: at},
			})
			if _, err := provenance.VerifyImage(context.Background(), imageDigest, b, imagePolicy(), tr); err == nil {
				t.Fatal("bundle carrying foreign timestamp verified")
			}
		case 4: // Legacy envelope with Rekor bundle => signed time is entry's integratedTime
			e := s.Envelope(t, imageDigest, imageIdentity, imageIssuer, provtest.EnvelopeOptions{
				IntegratedAt: at,
				Timestamp:    rapid.Bool().Draw(rt, "withTS"),
			})
			vi, err := provenance.VerifyImage(context.Background(), imageDigest, e, imagePolicy(), tr)
			if err != nil || vi.RekorIntegratedTime != at.Unix() {
				t.Fatalf("envelope signed time = (%+v, %v), want %d", vi, err, at.Unix())
			}
		}
	})
}
