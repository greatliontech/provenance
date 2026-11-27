package provtest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/greatliontech/provenance"
	"github.com/greatliontech/provenance/provtest"
	"golang.org/x/mod/sumdb/note"
)

const (
	subject = "signer@example.com"
	issuer  = "https://accounts.example.com"
	digest  = "sha256:8d1b7cf2f8a1f2a1e1c4b5d0a2f2e8e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5"
)

type recorder struct {
	testing.TB
	failed string
}

func (r *recorder) Helper()           {}
func (r *recorder) Fatal(args ...any) { r.failed = fmt.Sprint(args...); runtime.Goexit() }
func (r *recorder) Fatalf(format string, args ...any) {
	r.failed = fmt.Sprintf(format, args...)
	runtime.Goexit()
}
func (r *recorder) Errorf(format string, args ...any) { r.failed = fmt.Sprintf(format, args...) }

func record(t *testing.T, build func(*recorder)) string {
	t.Helper()
	r := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		build(r)
	}()
	<-done
	return r.failed
}

func TestBundleEntryCarriesPath(t *testing.T) {
	s := provtest.New(t)
	var b struct {
		VerificationMaterial struct {
			TlogEntries []struct {
				InclusionProof struct {
					Hashes []string `json:"hashes"`
				} `json:"inclusionProof"`
			} `json:"tlogEntries"`
		} `json:"verificationMaterial"`
	}
	if err := json.Unmarshal(s.Bundle(t, digest, subject, issuer, provtest.BundleOptions{}).JSON, &b); err != nil {
		t.Fatal(err)
	}
	entries := b.VerificationMaterial.TlogEntries
	if len(entries) != 1 || len(entries[0].InclusionProof.Hashes) == 0 {
		t.Fatalf("the bundle's entry walks no Merkle path: %+v", entries)
	}
}

func TestCarriersVerify(t *testing.T) {
	s := provtest.New(t)
	policy := provenance.Identity{Issuer: issuer, Subject: subject}
	edge := time.Now().Add(-59 * time.Second)
	for name, c := range map[string]provenance.ImageCarrier{
		"bundle":           s.Bundle(t, digest, subject, issuer, provtest.BundleOptions{}),
		"bundle at edge":   s.Bundle(t, digest, subject, issuer, provtest.BundleOptions{Entry: provtest.EntryOptions{IntegratedAt: edge}}),
		"envelope":         s.Envelope(t, digest, subject, issuer, provtest.EnvelopeOptions{}),
		"envelope at edge": s.Envelope(t, digest, subject, issuer, provtest.EnvelopeOptions{IntegratedAt: edge, Timestamp: true, WithChain: true}),
	} {
		if vi, err := provenance.VerifyImage(context.Background(), digest, c, policy, s.TrustedRoot()); err != nil || vi.Subject != subject {
			t.Errorf("%s: %v %+v", name, err, vi)
		}
	}
}

func TestBuildersRefuse(t *testing.T) {
	s := provtest.New(t)
	for name, build := range map[string]func(*recorder){
		"bundle past validity": func(r *recorder) {
			s.Bundle(r, digest, subject, issuer, provtest.BundleOptions{Entry: provtest.EntryOptions{IntegratedAt: time.Now().Add(time.Hour)}})
		},
		"bundle before validity": func(r *recorder) {
			s.Bundle(r, digest, subject, issuer, provtest.BundleOptions{Entry: provtest.EntryOptions{IntegratedAt: time.Now().Add(-time.Hour)}})
		},
		"envelope past validity": func(r *recorder) {
			s.Envelope(r, digest, subject, issuer, provtest.EnvelopeOptions{IntegratedAt: time.Now().Add(time.Hour)})
		},
		"entry past validity": func(r *recorder) {
			leaf, key := s.Leaf(r, subject, issuer)
			s.LogEntry(r, leaf, hashedRekord(r, leaf, key, []byte("late")), time.Now().Add(time.Hour))
		},
	} {
		if failed := record(t, build); !strings.Contains(failed, "outside the leaf's validity") || !strings.Contains(failed, "move the root's window") {
			t.Errorf("%s: %q", name, failed)
		}
	}
	for name, body := range map[string]string{"not JSON": "{", "no kind": "{}", "no version": `{"kind":"hashedrekord"}`} {
		if failed := record(t, func(r *recorder) {
			leaf, _ := s.Leaf(r, subject, issuer)
			s.LogEntry(r, leaf, []byte(body), time.Time{})
		}); !strings.Contains(failed, "entry body") {
			t.Errorf("a body that is not an entry (%s): %q", name, failed)
		}
	}
	if failed := record(t, func(r *recorder) { provtest.Statement(r, "deadbeef", provtest.CosignSignPredicateType) }); !strings.Contains(failed, "is not <algorithm>:<hex>") {
		t.Errorf("a colonless digest: %q", failed)
	}
	if failed := record(t, func(r *recorder) { provtest.PEM(r, nil) }); failed == "" {
		t.Error("a nil certificate rendered")
	}
}

func hashedRekord(t testing.TB, leaf *x509.Certificate, key *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	h := sha256.Sum256(message)
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	body, err := provenance.HashedRekordBody(context.Background(), message, sig, leaf)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

type noteVerifier struct {
	name string
	hint uint32
	pub  *ecdsa.PublicKey
}

func (v noteVerifier) Name() string    { return v.name }
func (v noteVerifier) KeyHash() uint32 { return v.hint }
func (v noteVerifier) Verify(msg, sig []byte) bool {
	sum := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(v.pub, sum[:], sig)
}

func TestLogEntryVerifies(t *testing.T) {
	s := provtest.New(t)
	leaf, key := s.Leaf(t, subject, issuer)
	tle := s.LogEntry(t, leaf, hashedRekord(t, leaf, key, []byte("signed bytes")), time.Time{})
	if tle.Kind != "hashedrekord" || tle.Version != "0.0.1" {
		t.Fatalf("kind = %s/%s", tle.Kind, tle.Version)
	}
	if other := s.LogEntry(t, leaf, []byte(`{"kind":"dsse","apiVersion":"0.0.2","spec":{}}`), time.Time{}); other.Kind != "dsse" || other.Version != "0.0.2" {
		t.Fatalf("kind of another body = %s/%s", other.Kind, other.Version)
	}
	if len(tle.Hashes) == 0 {
		t.Fatal("the inclusion proof walks no Merkle path")
	}
	logs := s.RekorLogs(t)
	pub := logs[s.RekorLogID(t)].PublicKey.(*ecdsa.PublicKey)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	spkiSum := sha256.Sum256(spki)
	nv := noteVerifier{
		name: "rekor.provtest.invalid",
		hint: binary.BigEndian.Uint32(spkiSum[:4]),
		pub:  pub,
	}
	n, err := note.Open([]byte(tle.Checkpoint), note.VerifierList(nv))
	if err != nil {
		t.Fatalf("checkpoint open: %v", err)
	}
	lines := strings.SplitN(n.Text, "\n", 4)
	if len(lines) < 3 {
		t.Fatalf("malformed checkpoint text %q", n.Text)
	}
	cpSize, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || cpSize != tle.TreeSize {
		t.Fatalf("checkpoint size = %v (%v), want %d", cpSize, err, tle.TreeSize)
	}
	cpRoot, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || !bytes.Equal(cpRoot, tle.RootHash) {
		t.Fatalf("checkpoint root mismatch: %v", err)
	}
	foreign := s.LogEntryWith(t, leaf, hashedRekord(t, leaf, key, []byte("signed bytes")), provtest.EntryOptions{CheckpointBy: provtest.New(t)})
	if _, err := note.Open([]byte(foreign.Checkpoint), note.VerifierList(nv)); err == nil {
		t.Fatal("a checkpoint another log signed verified by this log's key")
	}
}

func TestConcurrentUse(t *testing.T) {
	s := provtest.New(t)
	var wg sync.WaitGroup
	recorders := make([]*recorder, 8)
	for i := range recorders {
		r := &recorder{TB: t}
		recorders[i] = r
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				s.Bundle(r, digest, subject, issuer, provtest.BundleOptions{})
			} else {
				s.Envelope(r, digest, subject, issuer, provtest.EnvelopeOptions{Timestamp: true})
			}
			s.RekorLogs(r)
			s.RootJSON()
		}(i)
	}
	wg.Wait()
	for i, r := range recorders {
		if r.failed != "" {
			t.Errorf("goroutine %d: %s", i, r.failed)
		}
	}
}

func TestSignedTagVerifies(t *testing.T) {
	s := provtest.New(t)
	leaf, key := s.Leaf(t, subject, issuer)
	id := provenance.Identity{Subject: subject, Issuer: issuer}
	payload := []byte("object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\n" +
		"tagger Test Signer <signer@example.com> 1700000100 +0000\n\nrelease v1\n")
	tag := s.SignedTag(t, leaf, key, payload, provtest.TagOptions{})
	if !bytes.HasPrefix(tag, payload) {
		t.Fatalf("tag does not begin with payload: %q", tag)
	}
	inBody := tag[len(payload):]
	if blk, rest := pem.Decode(inBody); blk == nil || blk.Type != "SIGNED MESSAGE" || len(rest) != 0 {
		t.Fatalf("the signature block: %+v, rest %q", blk, rest)
	}
	obj := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: tag}
	if _, err := provenance.Verify(context.Background(), obj, id, s.TrustedRoot(), true); err != nil {
		t.Fatalf("the log's entry embedded: %v", err)
	}
	commitPayload := []byte("tree 0123456789abcdef0123456789abcdef01234567\n" +
		"author Test Signer <signer@example.com> 1700000100 +0000\n" +
		"committer Test Signer <signer@example.com> 1700000100 +0000\n\ncommit v1\n")
	commit := provenance.Object{Kind: provenance.Commit, Format: provenance.SHA1, Raw: s.SignedCommit(t, leaf, key, commitPayload, provenance.SHA1, provtest.TagOptions{})}
	if _, err := provenance.Verify(context.Background(), commit, id, s.TrustedRoot(), true); err != nil {
		t.Fatalf("signed commit embedded: %v", err)
	}
	bare := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: s.SignedTag(t, leaf, key, payload, provtest.TagOptions{NoEntry: true})}
	if has, err := provenance.HasEmbeddedRekor(bare); err != nil || has {
		t.Fatalf("no entry embedded: has=%v %v", has, err)
	}
	if _, err := provenance.Verify(context.Background(), bare, id, s.TrustedRoot(), false); err != nil {
		t.Fatalf("no entry, transparency not required: %v", err)
	}
	foreign := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: s.SignedTag(t, leaf, key, payload, provtest.TagOptions{Entry: provtest.EntryOptions{CheckpointBy: provtest.New(t)}})}
	if _, err := provenance.Verify(context.Background(), foreign, id, s.TrustedRoot(), true); err == nil || !strings.Contains(err.Error(), "checkpoint") {
		t.Fatalf("a checkpoint another log signed: %v", err)
	}
	shaped := 0
	unanchored := provenance.Object{Kind: provenance.Tag, Format: provenance.SHA1, Raw: s.SignedTag(t, leaf, key, payload, provtest.TagOptions{Shape: func(message, sig []byte) *provtest.TransparencyLogEntry {
		shaped++
		if len(message) == 0 || len(sig) == 0 {
			t.Fatal("the shape saw no message or signature")
		}
		body, err := provenance.HashedRekordBody(context.Background(), message, sig, leaf)
		if err != nil {
			t.Fatal(err)
		}
		e := s.LogEntry(t, leaf, body, time.Time{})
		e.Checkpoint = ""
		return e
	}})}
	if shaped != 1 {
		t.Fatalf("the shape ran %d times", shaped)
	}
	if _, err := provenance.Verify(context.Background(), unanchored, id, s.TrustedRoot(), true); err == nil || !strings.Contains(err.Error(), "carries none") {
		t.Fatalf("the shaped entry without a checkpoint: %v", err)
	}
}

func TestSignedTagRefuses(t *testing.T) {
	s := provtest.New(t)
	leaf, key := s.Leaf(t, subject, issuer)
	_, other := s.Leaf(t, subject, issuer)
	payload := []byte("object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\n" +
		"tagger Test Signer <signer@example.com> 1700000100 +0000\n\nrelease v1\n")
	none := func(message, sig []byte) *provtest.TransparencyLogEntry { return nil }
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, edPub, edKey)
	if err != nil {
		t.Fatal(err)
	}
	edLeaf, err := x509.ParseCertificate(edDER)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		leaf *x509.Certificate
		key  *ecdsa.PrivateKey
		opts provtest.TagOptions
		want string
	}{
		"a leaf not ECDSA":       {edLeaf, key, provtest.TagOptions{}, "not ECDSA"},
		"a key not the leaf's":   {leaf, other, provtest.TagOptions{}, "not the leaf's"},
		"NoEntry beside a shape": {leaf, key, provtest.TagOptions{NoEntry: true, Shape: none}, "conflict"},
		"a shape returning nil":  {leaf, key, provtest.TagOptions{Shape: none}, "no entry"},
	} {
		if failed := record(t, func(r *recorder) { s.SignedTag(r, c.leaf, c.key, payload, c.opts) }); !strings.Contains(failed, c.want) {
			t.Errorf("%s: failed with %q, want %q", name, failed, c.want)
		}
	}
}

func TestPKIXKeyBuildersVerify(t *testing.T) {
	for name, key := range map[string]*provtest.PKIXKey{
		"ecdsa-p256": provtest.NewPKIXKey(t),
		"ed25519":    provtest.NewPKIXEd25519Key(t),
		"rsa-2048":   provtest.NewPKIXRSAKey(t),
	} {
		t.Run(name, func(t *testing.T) {
			pk, err := provenance.ParsePinnedKey(provenance.PKIX, key.Public())
			if err != nil {
				t.Fatalf("ParsePinnedKey: %v", err)
			}
			if pk.Fingerprint() != key.Fingerprint() {
				t.Fatalf("fingerprint = %q, want %q", pk.Fingerprint(), key.Fingerprint())
			}
			for cname, c := range map[string]provenance.ImageCarrier{
				"bundle":   key.Bundle(t, digest, provtest.PKIXCarrierOptions{}),
				"envelope": key.Envelope(t, digest, provtest.PKIXCarrierOptions{}),
			} {
				vk, err := provenance.VerifyImagePinned(digest, c, []provenance.PinnedKey{pk})
				if err != nil || vk.Fingerprint != key.Fingerprint() || vk.Kind != provenance.PKIX {
					t.Fatalf("%s: VerifyImagePinned = %+v, %v", cname, vk, err)
				}
			}
		})
	}
}
