package provenance

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
)

type checkpointLog struct {
	signer crypto.Signer
	log    *transparencyLog
	tr     *TrustedRoot
}

func newCheckpointLog(t *testing.T, key crypto.Signer, baseURL string) *checkpointLog {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(spki)
	keyDetails := "PKIX_ECDSA_P256_SHA_256"
	if _, isEd := key.Public().(ed25519.PublicKey); isEd {
		keyDetails = "PKIX_ED25519"
	}
	doc := map[string]any{
		"mediaType": trustedRootMediaType01,
		"tlogs": []map[string]any{{
			"baseUrl":       baseURL,
			"hashAlgorithm": "SHA2_256",
			"logId":         map[string]any{"keyId": base64.StdEncoding.EncodeToString(sum[:])},
			"publicKey": map[string]any{
				"rawBytes":   base64.StdEncoding.EncodeToString(spki),
				"keyDetails": keyDetails,
				"validFor":   map[string]any{"start": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
			},
		}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := ParseTrustedRoot(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &checkpointLog{
		signer: key,
		log:    pinned.rekorLogs[hex.EncodeToString(sum[:])],
		tr:     pinned,
	}
}

func ecdsaLog(t *testing.T, baseURL string) *checkpointLog {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return newCheckpointLog(t, key, baseURL)
}

type testNoteSigner struct {
	name string
	hint uint32
	key  crypto.Signer
}

func (s testNoteSigner) Name() string    { return s.name }
func (s testNoteSigner) KeyHash() uint32 { return s.hint }
func (s testNoteSigner) Sign(msg []byte) ([]byte, error) {
	if _, isEd := s.key.Public().(ed25519.PublicKey); isEd {
		return s.key.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	sum := sha256.Sum256(msg)
	return s.key.Sign(rand.Reader, sum[:], crypto.SHA256)
}

func formatCheckpointText(origin string, size uint64, rootHash []byte) string {
	return fmt.Sprintf("%s\n%d\n%s\n", origin, size, base64.StdEncoding.EncodeToString(rootHash))
}

func (l *checkpointLog) v1(t *testing.T, size uint64, rootHash []byte) string {
	t.Helper()
	const host = "rekor.checkpoint.invalid"
	origin := fmt.Sprintf("%s - %d", host, 1)
	ns := testNoteSigner{
		name: host,
		hint: rekorV1Hint(l.signer.Public()),
		key:  l.signer,
	}
	signed, err := note.Sign(&note.Note{Text: formatCheckpointText(origin, size, rootHash)}, ns)
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func (l *checkpointLog) v2(t *testing.T, origin string, size uint64, rootHash []byte) string {
	t.Helper()
	hint, ok := c2spKeyHint(origin, l.signer.Public())
	if !ok {
		t.Fatalf("c2spKeyHint(%q, %T) failed", origin, l.signer.Public())
	}
	ns := testNoteSigner{
		name: origin,
		hint: hint,
		key:  l.signer,
	}
	signed, err := note.Sign(&note.Note{Text: formatCheckpointText(origin, size, rootHash)}, ns)
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// A checkpoint is judged by the pinned log the entry names: signed by
// its key under either generation's key-hint convention — Rekor v1's
// SPKI hash, Rekor v2's C2SP hint — in the log's name, over the
// proof's root and tree size, a v2 origin the pinned base URL's host;
// other signers on the note are passed over; anything else fails
// (REQ-verify-embedded-rekor).
func TestJudgeCheckpoint(t *testing.T) {
	l := ecdsaLog(t, "https://rekor.checkpoint.invalid")
	other := ecdsaLog(t, "https://rekor.checkpoint.invalid")
	rootHash := sha256.Sum256([]byte("a tree"))
	good := l.v1(t, 2, rootHash[:])
	if err := judgeCheckpoint(good, rootHash[:], 2, l.log); err != nil {
		t.Fatalf("a Rekor v1 checkpoint the log signed over the proof's root and size: %v", err)
	}
	if err := judgeCheckpoint(l.v2(t, "rekor.checkpoint.invalid", 2, rootHash[:]), rootHash[:], 2, l.log); err != nil {
		t.Fatalf("a Rekor v2 checkpoint the log signed: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := newCheckpointLog(t, edKey, "https://rekor.checkpoint.invalid")
	if err := judgeCheckpoint(ed.v2(t, "rekor.checkpoint.invalid", 2, rootHash[:]), rootHash[:], 2, ed.log); err != nil {
		t.Fatalf("an ed25519 log's Rekor v2 checkpoint: %v", err)
	}
	others := other.v1(t, 2, rootHash[:])
	cosigned := good + others[strings.LastIndex(others, "\n\n")+2:]
	if err := judgeCheckpoint(cosigned, rootHash[:], 2, l.log); err != nil {
		t.Fatalf("a co-signed checkpoint: %v", err)
	}
	sigLine := good[strings.LastIndex(good, "\n\n")+2:]
	tampered := good[:strings.LastIndex(good, "\n\n")+2] + strings.Replace(sigLine, sigLine[len(sigLine)-6:len(sigLine)-5], "A", 1)
	if tampered == good {
		tampered = good[:strings.LastIndex(good, "\n\n")+2] + strings.Replace(sigLine, sigLine[len(sigLine)-6:len(sigLine)-5], "B", 1)
	}
	if err := judgeCheckpoint(tampered, rootHash[:], 2, l.log); err == nil || !strings.Contains(err.Error(), "not signed by the pinned log key") {
		t.Fatalf("a tampered signature: %v", err)
	}
	for name, tc := range map[string]struct {
		envelope string
		root     []byte
		size     int64
		want     string
	}{
		"none carried":                      {"", rootHash[:], 2, "carries none"},
		"not a note":                        {"rekor.checkpoint.invalid - 1\n2\n", rootHash[:], 2, "malformed note"},
		"another log's key":                 {other.v1(t, 2, rootHash[:]), rootHash[:], 2, "not signed by the pinned log key"},
		"another root":                      {good, sha256.New().Sum(nil), 2, "root the inclusion proof does not reach"},
		"another size":                      {good, rootHash[:], 3, "names a tree of 2, the inclusion proof 3"},
		"v2 origin not the base URL's host": {l.v2(t, "elsewhere.invalid", 2, rootHash[:]), rootHash[:], 2, "not the host of the pinned log's base URL"},
		"neither generation's origin":       {strings.Replace(good, " - 1\n", " - tree\n", 1), rootHash[:], 2, "neither a Rekor v1 nor a Rekor v2 origin"},
	} {
		err := judgeCheckpoint(tc.envelope, tc.root, tc.size, l.log)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	bare := ecdsaLog(t, "")
	if err := judgeCheckpoint(bare.v2(t, "rekor.checkpoint.invalid", 2, rootHash[:]), rootHash[:], 2, bare.log); err == nil || !strings.Contains(err.Error(), "base URL") {
		t.Fatalf("a v2 checkpoint under a log with no base URL: %v", err)
	}
	if err := judgeCheckpoint(l.v2(t, "rekor.checkpoint.invalid", 2, rootHash[:]), rootHash[:], 2, nil); err == nil || !strings.Contains(err.Error(), "no public key") {
		t.Fatalf("a v2 checkpoint under a nil log: %v", err)
	}
}
