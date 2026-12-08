package provenance

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type testLogEntryAnon struct {
	Body           string  `json:"body"`
	IntegratedTime *int64  `json:"integratedTime"`
	LogID          *string `json:"logID"`
	LogIndex       *int64  `json:"logIndex"`
	Verification   *struct {
		InclusionProof *struct {
			Checkpoint *string  `json:"checkpoint"`
			Hashes     []string `json:"hashes"`
			LogIndex   *int64   `json:"logIndex"`
			RootHash   *string  `json:"rootHash"`
			TreeSize   *int64   `json:"treeSize"`
		} `json:"inclusionProof"`
		SignedEntryTimestamp []byte `json:"signedEntryTimestamp"`
	} `json:"verification"`
}

func rekorEntryToAnon(e *rekorLogEntry) *testLogEntryAnon {
	out := &testLogEntryAnon{
		Body:           base64.StdEncoding.EncodeToString(e.CanonicalizedBody),
		IntegratedTime: &e.IntegratedTime,
		LogIndex:       &e.LogIndex,
	}
	logID := hex.EncodeToString(e.LogID)
	out.LogID = &logID
	out.Verification = &struct {
		InclusionProof *struct {
			Checkpoint *string  `json:"checkpoint"`
			Hashes     []string `json:"hashes"`
			LogIndex   *int64   `json:"logIndex"`
			RootHash   *string  `json:"rootHash"`
			TreeSize   *int64   `json:"treeSize"`
		} `json:"inclusionProof"`
		SignedEntryTimestamp []byte `json:"signedEntryTimestamp"`
	}{
		SignedEntryTimestamp: append([]byte(nil), e.SignedEntryTimestamp...),
	}
	if e.InclusionProof != nil {
		hashes := make([]string, len(e.InclusionProof.Hashes))
		for i, h := range e.InclusionProof.Hashes {
			hashes[i] = hex.EncodeToString(h)
		}
		rh := hex.EncodeToString(e.InclusionProof.RootHash)
		cp := e.InclusionProof.Checkpoint
		li := e.InclusionProof.LogIndex
		ts := e.InclusionProof.TreeSize
		out.Verification.InclusionProof = &struct {
			Checkpoint *string  `json:"checkpoint"`
			Hashes     []string `json:"hashes"`
			LogIndex   *int64   `json:"logIndex"`
			RootHash   *string  `json:"rootHash"`
			TreeSize   *int64   `json:"treeSize"`
		}{
			Checkpoint: &cp,
			Hashes:     hashes,
			LogIndex:   &li,
			RootHash:   &rh,
			TreeSize:   &ts,
		}
	}
	return out
}

// TestRekoroidGoldenFidelity reproduces gitsign v0.16.0's own TestOID
// assertion: round-trip the golden tlog.json through the CMS attribute
// encoder, recompute the HashedRekord body from gitsign's recorded real
// signed commit (message/sig/cert), decode via the production pure-Go
// decoder + canonicalizer, and assert the result matches the golden
// LogEntryAnon byte-for-byte.
func TestRekoroidGoldenFidelity(t *testing.T) {
	raw, err := os.ReadFile("testdata/gitsign-oid-commit.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, sig, err := splitSignature(Object{Kind: Commit, Format: SHA1, Raw: raw})
	if err != nil {
		t.Fatalf("split commit: %v", err)
	}

	der, leaf := signerOf(t, sig)
	si, err := parseCMS(der)
	if err != nil {
		t.Fatalf("parse CMS: %v", err)
	}
	message, _, err := si.marshaledSignedAttrs()
	if err != nil {
		t.Fatalf("marshal signed attrs: %v", err)
	}

	want := new(testLogEntryAnon)
	if err := json.Unmarshal(readFixture(t, "gitsign-oid-tlog.json"), want); err != nil {
		t.Fatal(err)
	}
	attrs, err := toAttributes(t, want)
	if err != nil {
		t.Fatalf("toAttributes: %v", err)
	}
	gotEntry, err := toLogEntry(context.Background(), message, si.Signature, leaf, attrs)
	if err != nil {
		t.Fatalf("toLogEntry: %v", err)
	}
	got := rekorEntryToAnon(gotEntry)
	if !reflect.DeepEqual(want, got) {
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("pure-Go toLogEntry diverged from gitsign golden:\nwant:\n%s\ngot:\n%s", wantJSON, gotJSON)
	}
	// Also confirm the canonicalized body JSON matches the golden base64 body byte-for-byte.
	wantBody, err := base64.StdEncoding.DecodeString(want.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wantBody, gotEntry.CanonicalizedBody) {
		t.Fatalf("canonicalized body mismatch:\nwant: %s\ngot:  %s", wantBody, gotEntry.CanonicalizedBody)
	}
}

func bindHashedRekordBody(ctx context.Context, e *rekorLogEntry, message, sig []byte, cert *x509.Certificate) error {
	body, err := HashedRekordBody(ctx, message, sig, cert)
	if err != nil {
		return err
	}
	e.CanonicalizedBody = body
	return nil
}

func toLogEntry(ctx context.Context, message []byte, sig []byte, cert *x509.Certificate, attrs []cmsAttribute) (*rekorLogEntry, error) {
	out, err := entryFromAttrs(attrs)
	if err != nil {
		return nil, err
	}
	if err := bindHashedRekordBody(ctx, out, message, sig, cert); err != nil {
		return nil, err
	}
	return out, nil
}

// TestEntryFromAttrs pins the embedded-entry decode stage: each layer's
// failure carries its own message so a missing attribute is never
// misread as a corrupt one.
func TestEntryFromAttrs(t *testing.T) {
	t.Run("missing attribute fails", func(t *testing.T) {
		if _, err := entryFromAttrs(nil); err == nil ||
			!strings.Contains(err.Error(), "error unmarshalling attribute") {
			t.Fatalf("entryFromAttrs(empty) = %v, want attribute error", err)
		}
	})
	t.Run("attribute with invalid proto bytes fails", func(t *testing.T) {
		attr := makeCMSAttribute(t, oidRekorTransparencyLogEntry(), []byte("not a proto"))
		if _, err := entryFromAttrs([]cmsAttribute{attr}); err == nil ||
			!strings.Contains(err.Error(), "unmarshalling TransparencyLogEntry") {
			t.Fatalf("entryFromAttrs(bad proto) = %v, want proto error", err)
		}
	})
}

// TestUnmarshalAttribute pins the attribute plumbing shared by decode
// and detection: a missing OID and an ASN.1 type mismatch each report
// their own stage.
func TestUnmarshalAttribute(t *testing.T) {
	t.Run("missing oid", func(t *testing.T) {
		var b []byte
		if err := unmarshalAttribute(nil, oidRekorTransparencyLogEntry(), &b); err == nil ||
			!strings.Contains(err.Error(), "get oid") {
			t.Fatalf("unmarshalAttribute(empty) = %v, want get-oid error", err)
		}
	})
	t.Run("wrong ASN.1 type", func(t *testing.T) {
		attr := makeCMSAttribute(t, oidRekorTransparencyLogEntry(), 42) // INTEGER, not OCTET STRING
		var b []byte
		if err := unmarshalAttribute([]cmsAttribute{attr}, oidRekorTransparencyLogEntry(), &b); err == nil ||
			!strings.Contains(err.Error(), "asn1.unmarshal") {
			t.Fatalf("unmarshalAttribute(INTEGER) = %v, want asn1 error", err)
		}
	})
}

// TestBindHashedRekordBody pins the binding stage in isolation.
func TestBindHashedRekordBody(t *testing.T) {
	ctx := context.Background()
	t.Run("nil certificate fails at marshal", func(t *testing.T) {
		e := &rekorLogEntry{}
		if err := bindHashedRekordBody(ctx, e, []byte("m"), []byte("s"), nil); err == nil ||
			!strings.Contains(err.Error(), "error marshalling cert") {
			t.Fatalf("bindHashedRekordBody(nil cert) = %v, want marshal error", err)
		}
	})
	t.Run("mismatched triple fails at canonicalization", func(t *testing.T) {
		_, leaf := fixtureSigLeaf(t)
		e := &rekorLogEntry{}
		if err := bindHashedRekordBody(ctx, e, []byte("m"), []byte("not the signature"), leaf); err == nil ||
			!strings.Contains(err.Error(), "canonicalizing entry") {
			t.Fatalf("bindHashedRekordBody(bad triple) = %v, want canonicalize error", err)
		}
	})
	t.Run("sets the recomputed body for the genuine triple", func(t *testing.T) {
		sig, leaf := fixtureSigLeaf(t)
		message, siSig, _, err := parseSignerInfo(sig, leaf)
		if err != nil {
			t.Fatalf("parseSignerInfo: %v", err)
		}
		e := &rekorLogEntry{}
		if err := bindHashedRekordBody(ctx, e, message, siSig, leaf); err != nil {
			t.Fatalf("bindHashedRekordBody = %v, want nil", err)
		}
		if len(e.CanonicalizedBody) == 0 || !json.Valid(e.CanonicalizedBody) {
			t.Fatalf("e.CanonicalizedBody = %q, want valid canonical JSON", e.CanonicalizedBody)
		}
	})
}
