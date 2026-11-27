package provenance_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/greatliontech/provenance"
	"github.com/greatliontech/provenance/provtest"
	"pgregory.net/rapid"
)

// TestVerifySignedTimeProperty proves REQ-verify-signed-time across the
// git object and authority-window space: with transparency required,
// Verify judges the leaf certificate chain, the Rekor log key window,
// and the embedded Certificate Transparency SCT against the pinned
// trusted root at the entry's integrated time, failing closed whenever
// any of those authorities does not cover that time, whereas
// certificate-only verification judges no signed time.
func TestVerifySignedTimeProperty(t *testing.T) {
	s := provtest.New(t)
	const (
		subj = "signer@example.com"
		iss  = "https://accounts.example.com"
	)
	policy := provenance.Identity{Subject: subj, Issuer: iss}
	leaf, key := s.Leaf(t, subj, iss)

	// Precompute mutated trusted roots from s.RootJSON():
	// 1. Valid root
	validRoot := s.TrustedRoot()
	// 2. Stripped CT logs
	var baseDoc map[string]json.RawMessage
	if err := json.Unmarshal(s.RootJSON(), &baseDoc); err != nil {
		t.Fatal(err)
	}
	noCTMap := make(map[string]json.RawMessage, len(baseDoc))
	for k, v := range baseDoc {
		if k != "ctlogs" {
			noCTMap[k] = v
		}
	}
	noCTJSON, err := json.Marshal(noCTMap)
	if err != nil {
		t.Fatal(err)
	}
	noCTRoot, err := provenance.ParseTrustedRoot(noCTJSON)
	if err != nil {
		t.Fatal(err)
	}
	// 3. Expired Rekor log window (before any drawn integrated time)
	pastLogs := s.RekorLogs(t)
	for _, l := range pastLogs {
		l.ValidityPeriodStart = time.Now().Add(-48 * time.Hour)
		l.ValidityPeriodEnd = time.Now().Add(-24 * time.Hour)
	}
	expiredRekorRoot := s.TrustedRootWithRekorLogs(t, pastLogs)

	rapid.Check(t, func(rt *rapid.T) {
		secOffset := rapid.IntRange(-45, 300).Draw(rt, "secOffset")
		at := time.Now().Add(time.Duration(secOffset) * time.Second).Truncate(time.Second)
		msg := rapid.StringMatching(`[A-Za-z0-9 ]{1,32}`).Draw(rt, "msg")
		useCommit := rapid.Bool().Draw(rt, "useCommit")
		format := provenance.SHA1
		if rapid.Bool().Draw(rt, "sha256") {
			format = provenance.SHA256
		}

		var obj provenance.Object
		entryOpts := provtest.TagOptions{Entry: provtest.EntryOptions{IntegratedAt: at}}
		if useCommit {
			payload := []byte("tree 0123456789abcdef0123456789abcdef01234567\n" +
				"author A <a@example.com> 1700000000 +0000\n" +
				"committer A <a@example.com> 1700000000 +0000\n\n" + msg + "\n")
			obj = provenance.Object{
				Kind:   provenance.Commit,
				Format: format,
				Raw:    s.SignedCommit(t, leaf, key, payload, format, entryOpts),
			}
		} else {
			payload := []byte("object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\n" +
				"tagger A <a@example.com> 1700000000 +0000\n\n" + msg + "\n")
			obj = provenance.Object{
				Kind:   provenance.Tag,
				Format: format,
				Raw:    s.SignedTag(t, leaf, key, payload, entryOpts),
			}
		}

		switch rapid.IntRange(0, 3).Draw(rt, "case") {
		case 0: // valid root, transparency required => succeeds with exact integrated time
			vi, err := provenance.Verify(context.Background(), obj, policy, validRoot, true)
			if err != nil {
				t.Fatalf("valid signed time failed: %v", err)
			}
			if vi.RekorIntegratedTime != at.Unix() {
				t.Fatalf("RekorIntegratedTime = %d, want %d", vi.RekorIntegratedTime, at.Unix())
			}
		case 1: // missing CT logs, transparency required => fails closed on SCT
			if _, err := provenance.Verify(context.Background(), obj, policy, noCTRoot, true); err == nil || !strings.Contains(err.Error(), "signed certificate timestamp") {
				t.Fatalf("missing CT logs with transparency required = %v, want SCT failure", err)
			}
		case 2: // missing CT logs, transparency NOT required => succeeds with RekorIntegratedTime == 0
			vi, err := provenance.Verify(context.Background(), obj, policy, noCTRoot, false)
			if err != nil || vi.RekorIntegratedTime != 0 {
				t.Fatalf("certificate-only verification = (%+v, %v), want nil err and zero time", vi, err)
			}
		case 3: // Rekor log key expired at integratedTime => fails closed
			if _, err := provenance.Verify(context.Background(), obj, policy, expiredRekorRoot, true); err == nil {
				t.Fatal("expired Rekor log window verified with transparency required")
			}
		}
	})
}
