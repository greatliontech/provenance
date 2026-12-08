// Package provtest is a pure-Go synthetic Sigstore and pinned-key
// fixture builder for tests in provenance and its consumers: a Fulcio CA
// with an embedded-SCT Certificate Transparency log, a Rekor log
// signing entry timestamps and checkpoints, an RFC 3161 Timestamp
// Authority, and pinned-key builders for OpenPGP, SSH (including FIDO
// sk-*), and PKIX public keys.
//
// Its markers and wire encodings are spelled independently of provenance's
// verifier constants so tests exercise real protocol shapes rather than
// shared symbols. A Sigstore is safe for concurrent use once built.
package provtest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/greatliontech/provenance"
	"golang.org/x/mod/sumdb/note"
)

// TransparencyLog configures a Rekor transparency log entry in a
// synthetic trusted root.
type TransparencyLog struct {
	BaseURL             string
	ID                  []byte
	ValidityPeriodStart time.Time
	ValidityPeriodEnd   time.Time
	PublicKey           crypto.PublicKey
}

// TransparencyLogEntry is a synthetic Rekor transparency-log entry.
type TransparencyLogEntry struct {
	LogIndex             int64
	LogID                []byte
	Kind                 string
	Version              string
	IntegratedTime       int64
	SignedEntryTimestamp []byte
	InclusionLogIndex    int64
	RootHash             []byte
	TreeSize             int64
	Hashes               [][]byte
	Checkpoint           string
	CanonicalizedBody    []byte
}

// Sigstore is one synthetic Sigstore deployment: its own Fulcio CA,
// Certificate Transparency log, Rekor log, RFC 3161 Timestamp
// Authority, and the pinned TrustedRoot anchoring them.
type Sigstore struct {
	rootCert     *x509.Certificate
	intermediate *x509.Certificate
	interKey     *ecdsa.PrivateKey
	ctKey        *ecdsa.PrivateKey
	rekorKey     *ecdsa.PrivateKey
	rekorID      [32]byte
	existing     [32]byte
	tsaRoot      *x509.Certificate
	tsaLeaf      *x509.Certificate
	tsaKey       *ecdsa.PrivateKey
	root         *provenance.TrustedRoot
	rootJSON     []byte
}

const rekorOrigin = "rekor.provtest.invalid"

// New builds a synthetic Sigstore whose root pins its own authorities
// and logs, valid from an hour ago for a day; each leaf it issues is
// valid from a minute before its issue to ten minutes after.
func New(t testing.TB) *Sigstore {
	t.Helper()
	s := &Sigstore{
		rekorKey: ecdsaKey(t),
		ctKey:    ecdsaKey(t),
		tsaKey:   ecdsaKey(t),
	}
	spki, err := x509.MarshalPKIXPublicKey(&s.rekorKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	s.rekorID = sha256.Sum256(spki)
	s.existing = sha256.Sum256(append([]byte{0}, []byte("provtest: the entry the log holds already")...))

	now := time.Now()
	rootKey := ecdsaKey(t)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "provtest-fulcio-root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	s.rootCert = issue(t, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)

	s.interKey = ecdsaKey(t)
	interTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "provtest-fulcio-intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	s.intermediate = issue(t, interTemplate, s.rootCert, &s.interKey.PublicKey, rootKey)

	tsaRootKey := ecdsaKey(t)
	tsaRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{Organization: []string{"provtest"}, CommonName: "provtest-tsa-root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	s.tsaRoot = issue(t, tsaRootTmpl, tsaRootTmpl, &tsaRootKey.PublicKey, tsaRootKey)
	tsaEKUVal, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	tsaLeafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{Organization: []string{"provtest"}, CommonName: "provtest-tsa-leaf"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 37},
			Critical: true,
			Value:    tsaEKUVal,
		}},
	}
	s.tsaLeaf = issue(t, tsaLeafTmpl, s.tsaRoot, &s.tsaKey.PublicKey, tsaRootKey)

	s.rootJSON, s.root = s.buildRoot(t, s.RekorLogs(t))
	return s
}

// TrustedRootWithRekorLogs builds a TrustedRoot with identical Fulcio,
// CT log, and TSA material, substituting rekor for the Rekor log map.
func (s *Sigstore) TrustedRootWithRekorLogs(t testing.TB, rekor map[string]*TransparencyLog) *provenance.TrustedRoot {
	t.Helper()
	_, tr := s.buildRoot(t, rekor)
	return tr
}

func (s *Sigstore) buildRoot(t testing.TB, rekor map[string]*TransparencyLog) ([]byte, *provenance.TrustedRoot) {
	t.Helper()
	now := time.Now()
	ctLogID := s.ctLogID(t)
	ctSPKI, err := x509.MarshalPKIXPublicKey(&s.ctKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	tlogs := make([]map[string]any, 0, len(rekor))
	keys := make([]string, 0, len(rekor))
	for k := range rekor {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		l := rekor[k]
		pubDER, keyDetails := marshalPublicKeyDetails(t, l.PublicKey)
		validFor := map[string]any{
			"start": l.ValidityPeriodStart.UTC().Format(time.RFC3339Nano),
		}
		if !l.ValidityPeriodEnd.IsZero() {
			validFor["end"] = l.ValidityPeriodEnd.UTC().Format(time.RFC3339Nano)
		}
		tlogObj := map[string]any{
			"baseUrl":       l.BaseURL,
			"hashAlgorithm": "SHA2_256",
			"logId": map[string]any{
				"keyId": base64.StdEncoding.EncodeToString(l.ID),
			},
			"publicKey": map[string]any{
				"rawBytes":   base64.StdEncoding.EncodeToString(pubDER),
				"keyDetails": keyDetails,
				"validFor":   validFor,
			},
		}
		tlogs = append(tlogs, tlogObj)
	}

	doc := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs":     tlogs,
		"certificateAuthorities": []map[string]any{{
			"uri": "https://fulcio.provtest.invalid",
			"certChain": map[string]any{
				"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(s.intermediate.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(s.rootCert.Raw)},
				},
			},
			"validFor": map[string]any{
				"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
				"end":   now.Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
			},
		}},
		"ctlogs": []map[string]any{{
			"baseUrl":       "https://ct.provtest.invalid",
			"hashAlgorithm": "SHA2_256",
			"logId": map[string]any{
				"keyId": base64.StdEncoding.EncodeToString(ctLogID[:]),
			},
			"publicKey": map[string]any{
				"rawBytes":   base64.StdEncoding.EncodeToString(ctSPKI),
				"keyDetails": "PKIX_ECDSA_P256_SHA_256",
				"validFor": map[string]any{
					"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
					"end":   now.Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
				},
			},
		}},
		"timestampAuthorities": []map[string]any{{
			"uri": "https://tsa.provtest.invalid",
			"certChain": map[string]any{
				"certificates": []map[string]any{
					{"rawBytes": base64.StdEncoding.EncodeToString(s.tsaLeaf.Raw)},
					{"rawBytes": base64.StdEncoding.EncodeToString(s.tsaRoot.Raw)},
				},
			},
			"validFor": map[string]any{
				"start": now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
				"end":   now.Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
			},
		}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := provenance.ParseTrustedRoot(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, pinned
}

func marshalPublicKeyDetails(t testing.TB, pub crypto.PublicKey) ([]byte, string) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return der, "PKIX_ECDSA_P256_SHA_256"
		case elliptic.P384():
			return der, "PKIX_ECDSA_P384_SHA_384"
		case elliptic.P521():
			return der, "PKIX_ECDSA_P521_SHA_512"
		}
	case ed25519.PublicKey:
		return der, "PKIX_ED25519"
	case *rsa.PublicKey:
		return der, "PKIX_RSA_PKCS1V15_2048_SHA256"
	}
	t.Fatalf("unsupported public key %T", pub)
	return nil, ""
}

// TrustedRoot returns the pinned TrustedRoot.
func (s *Sigstore) TrustedRoot() *provenance.TrustedRoot { return s.root }

// RootJSON returns a defensive copy of the raw trusted_root.json bytes.
func (s *Sigstore) RootJSON() []byte { return append([]byte(nil), s.rootJSON...) }

// Intermediate returns the Fulcio intermediate certificate.
func (s *Sigstore) Intermediate() *x509.Certificate { return s.intermediate }

// RekorLogs returns a fresh map of this Sigstore's Rekor log keyed by
// lowercase hex log ID.
func (s *Sigstore) RekorLogs(t testing.TB) map[string]*TransparencyLog {
	t.Helper()
	return map[string]*TransparencyLog{s.RekorLogID(t): {
		BaseURL:             "https://" + rekorOrigin,
		ID:                  append([]byte(nil), s.rekorID[:]...),
		ValidityPeriodStart: time.Now().Add(-time.Hour),
		ValidityPeriodEnd:   time.Now().Add(24 * time.Hour),
		PublicKey:           &s.rekorKey.PublicKey,
	}}
}

// RekorLogID returns the Rekor log's lowercase hex identifier.
func (s *Sigstore) RekorLogID(t testing.TB) string {
	t.Helper()
	return hex.EncodeToString(s.rekorID[:])
}

func (s *Sigstore) ctLogID(t testing.TB) [32]byte {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(&s.ctKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(spki)
}

const (
	leafBefore = time.Minute
	leafAfter  = 10 * time.Minute
)

// Leaf issues a short-lived Fulcio leaf certificate for subject and
// issuer carrying an embedded RFC 6962 SCT signed by this Sigstore's CT
// log.
func (s *Sigstore) Leaf(t testing.TB, subject, issuer string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	key := ecdsaKey(t)
	issuerDER, err := asn1.MarshalWithParams(issuer, "utf8")
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-leafBefore),
		NotAfter:     time.Now().Add(leafAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, Value: []byte(issuer)},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, Value: issuerDER},
		},
	}
	if strings.Contains(subject, "://") {
		u, err := url.Parse(subject)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, u)
	} else {
		template.EmailAddresses = []string{subject}
	}

	base := issue(t, template, s.intermediate, &key.PublicKey, s.interKey)
	logID := s.ctLogID(t)
	tsMillis := uint64(time.Now().UnixMilli())
	issuerKeyHash := sha256.Sum256(s.intermediate.RawSubjectPublicKeyInfo)
	tbsLen := len(base.RawTBSCertificate)

	var sctInput []byte
	sctInput = append(sctInput, 0, 0) // v1, certificate_timestamp
	sctInput = binary.BigEndian.AppendUint64(sctInput, tsMillis)
	sctInput = binary.BigEndian.AppendUint16(sctInput, 1) // precert_entry
	sctInput = append(sctInput, issuerKeyHash[:]...)
	sctInput = append(sctInput, byte(tbsLen>>16), byte(tbsLen>>8), byte(tbsLen))
	sctInput = append(sctInput, base.RawTBSCertificate...)
	sctInput = binary.BigEndian.AppendUint16(sctInput, 0) // empty extensions

	sctDigest := sha256.Sum256(sctInput)
	sctSig, err := ecdsa.SignASN1(rand.Reader, s.ctKey, sctDigest[:])
	if err != nil {
		t.Fatal(err)
	}

	var serializedSCT []byte
	serializedSCT = append(serializedSCT, 0) // v1
	serializedSCT = append(serializedSCT, logID[:]...)
	serializedSCT = binary.BigEndian.AppendUint64(serializedSCT, tsMillis)
	serializedSCT = binary.BigEndian.AppendUint16(serializedSCT, 0) // extensions
	serializedSCT = append(serializedSCT, 4, 3)                     // SHA256, ECDSA
	serializedSCT = binary.BigEndian.AppendUint16(serializedSCT, uint16(len(sctSig)))
	serializedSCT = append(serializedSCT, sctSig...)

	var sctList []byte
	sctList = binary.BigEndian.AppendUint16(sctList, uint16(2+len(serializedSCT)))
	sctList = binary.BigEndian.AppendUint16(sctList, uint16(len(serializedSCT)))
	sctList = append(sctList, serializedSCT...)

	asnList, err := asn1.Marshal(sctList)
	if err != nil {
		t.Fatal(err)
	}
	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
		Value: asnList,
	})
	return issue(t, template, s.intermediate, &key.PublicKey, s.interKey), key
}

// PEM renders c as a PEM CERTIFICATE block.
func PEM(t testing.TB, c *x509.Certificate) string {
	t.Helper()
	if c == nil || len(c.Raw) == 0 {
		t.Fatal("provtest: nil certificate")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// RefuseNetwork replaces http.DefaultTransport for the test's lifetime
// with one that fails the test on any network attempt.
func RefuseNetwork(t testing.TB) {
	t.Helper()
	prev := http.DefaultTransport
	http.DefaultTransport = refuseNetwork{t: t}
	t.Cleanup(func() { http.DefaultTransport = prev })
}

type refuseNetwork struct{ t testing.TB }

func (g refuseNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	g.t.Errorf("network attempt during offline verification: %s %s", r.Method, r.URL)
	return nil, fmt.Errorf("network disabled: %s", r.URL)
}

func signedTimeFor(t testing.TB, at time.Time, leaf *x509.Certificate) time.Time {
	t.Helper()
	if at.IsZero() {
		return time.Now()
	}
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		t.Fatalf("provtest: a signed time of %s is outside the leaf's validity (%s to %s); move the root's window instead", at.Format(time.RFC3339), leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	return at
}

// EntryOptions shape a synthetic Rekor entry.
type EntryOptions struct {
	IntegratedAt   time.Time
	CheckpointBy   *Sigstore
	CheckpointSize uint64
}

// LogEntry constructs a Rekor v1 entry over body with a 2-leaf Merkle
// inclusion proof, signed checkpoint, and signed entry timestamp.
func (s *Sigstore) LogEntry(t testing.TB, leaf *x509.Certificate, body []byte, at time.Time) *TransparencyLogEntry {
	t.Helper()
	return s.LogEntryWith(t, leaf, body, EntryOptions{IntegratedAt: at})
}

// LogEntryWith constructs a Rekor v1 entry under EntryOptions.
func (s *Sigstore) LogEntryWith(t testing.TB, leaf *x509.Certificate, body []byte, o EntryOptions) *TransparencyLogEntry {
	t.Helper()
	checkpointBy := s
	if o.CheckpointBy != nil {
		checkpointBy = o.CheckpointBy
	}
	at := signedTimeFor(t, o.IntegratedAt, leaf)
	var kind struct{ Kind, APIVersion string }
	if err := json.Unmarshal(body, &kind); err != nil {
		t.Fatalf("provtest: entry body: %v", err)
	}
	if kind.Kind == "" || kind.APIVersion == "" {
		t.Fatalf("provtest: entry body names no kind and version: %s", body)
	}
	const logIndex, treeSize = 1, 2
	checkpointSize := uint64(treeSize)
	if o.CheckpointSize != 0 {
		checkpointSize = o.CheckpointSize
	}
	leafHash := sha256.Sum256(append([]byte{0}, body...))
	rootHash := sha256.Sum256(append(append([]byte{1}, s.existing[:]...), leafHash[:]...))
	checkpoint := checkpointBy.signV1Checkpoint(t, rekorOrigin, 1, checkpointSize, rootHash[:])
	set, _ := s.signEntry(t, body, at, logIndex)
	return &TransparencyLogEntry{
		LogIndex:             logIndex,
		LogID:                append([]byte(nil), s.rekorID[:]...),
		Kind:                 kind.Kind,
		Version:              kind.APIVersion,
		IntegratedTime:       at.Unix(),
		SignedEntryTimestamp: set,
		InclusionLogIndex:    logIndex,
		RootHash:             append([]byte(nil), rootHash[:]...),
		TreeSize:             treeSize,
		Hashes:               [][]byte{append([]byte(nil), s.existing[:]...)},
		Checkpoint:           checkpoint,
		CanonicalizedBody:    append([]byte(nil), body...),
	}
}

func (s *Sigstore) signV1Checkpoint(t testing.TB, originHost string, treeID, size uint64, rootHash []byte) string {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(&s.rekorKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(spki)
	hint := binary.BigEndian.Uint32(sum[:4])
	signer := &ecdsaNoteSigner{
		name: originHost,
		hint: hint,
		key:  s.rekorKey,
	}
	text := fmt.Sprintf("%s - %d\n%d\n%s\n", originHost, treeID, size, base64.StdEncoding.EncodeToString(rootHash))
	signed, err := note.Sign(&note.Note{Text: text}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

type ecdsaNoteSigner struct {
	name string
	hint uint32
	key  *ecdsa.PrivateKey
}

func (n *ecdsaNoteSigner) Name() string    { return n.name }
func (n *ecdsaNoteSigner) KeyHash() uint32 { return n.hint }
func (n *ecdsaNoteSigner) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, n.key, h[:])
}

type rekorPayload struct {
	Body           string `json:"body"`
	IntegratedTime int64  `json:"integratedTime"`
	LogID          string `json:"logID"`
	LogIndex       int64  `json:"logIndex"`
}

func (s *Sigstore) signEntry(t testing.TB, body []byte, at time.Time, index int64) ([]byte, rekorPayload) {
	t.Helper()
	p := rekorPayload{
		Body:           base64.StdEncoding.EncodeToString(body),
		IntegratedTime: at.Unix(),
		LogID:          s.RekorLogID(t),
		LogIndex:       index,
	}
	// Keys in struct rekorPayload are already in exact UTF-16 code-unit order:
	// "body", "integratedTime", "logID", "logIndex", and values are base64/hex/int64.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		t.Fatal(err)
	}
	canonical := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	h := sha256.Sum256(canonical)
	sig, err := ecdsa.SignASN1(rand.Reader, s.rekorKey, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig, p
}

// TimestampResponse issues an RFC 3161 DER TimeStampResp signed by this
// Sigstore's Timestamp Authority over artifact at time at (or time.Now()
// when at.IsZero()).
func (s *Sigstore) TimestampResponse(t testing.TB, artifact []byte, at time.Time) []byte {
	t.Helper()
	if at.IsZero() {
		at = time.Now().UTC().Truncate(time.Second)
	} else {
		at = at.UTC().Truncate(time.Second)
	}
	imprintHash := sha256.Sum256(artifact)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	type msgImprint struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		HashedMessage []byte
	}
	type tstInfo struct {
		Version        int
		Policy         asn1.ObjectIdentifier
		MessageImprint msgImprint
		SerialNumber   *big.Int
		GenTime        time.Time `asn1:"generalized"`
	}
	infoDER, err := asn1.Marshal(tstInfo{
		Version: 1,
		Policy:  asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
		MessageImprint: msgImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1},
				Parameters: asn1.NullRawValue,
			},
			HashedMessage: imprintHash[:],
		},
		SerialNumber: serial,
		GenTime:      at,
	})
	if err != nil {
		t.Fatal(err)
	}
	certHash := sha256.Sum256(s.tsaLeaf.Raw)
	scv2DER, err := asn1.Marshal(struct {
		Certs []struct {
			CertHash []byte
		} `asn1:"sequence"`
	}{
		Certs: []struct {
			CertHash []byte
		}{{CertHash: certHash[:]}},
	})
	if err != nil {
		t.Fatal(err)
	}
	scv2AttrDER, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue `asn1:"set"`
	}{
		Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47},
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: scv2DER},
	})
	if err != nil {
		t.Fatal(err)
	}
	tokenDER := signCMS(t, infoDER, false, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}, []*x509.Certificate{s.tsaLeaf}, s.tsaKey, nil, []asn1.RawValue{{FullBytes: scv2AttrDER}})
	type pkiStatus struct {
		Status int
	}
	type tsResp struct {
		Status         pkiStatus
		TimeStampToken asn1.RawValue
	}
	respDER, err := asn1.Marshal(tsResp{
		Status:         pkiStatus{Status: 0},
		TimeStampToken: asn1.RawValue{FullBytes: tokenDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	return respDER
}

// TagOptions shape a signed git tag or commit.
type TagOptions struct {
	NoEntry bool
	Entry   EntryOptions
	Shape   func(message, sig []byte) *TransparencyLogEntry
}

// SignedTag signs payload as gitsign's offline mode writes an annotated
// tag: a detached CMS signature with an embedded Rekor
// TransparencyLogEntry unsigned attribute, appended in-body.
func (s *Sigstore) SignedTag(t testing.TB, leaf *x509.Certificate, key *ecdsa.PrivateKey, payload []byte, o TagOptions) []byte {
	t.Helper()
	sig := s.SigstoreSignatureOver(t, leaf, key, payload, o)
	return JoinTag(payload, sig)
}

// SignedCommit signs payload as gitsign's offline mode writes a commit
// in the header matching format.
func (s *Sigstore) SignedCommit(t testing.TB, leaf *x509.Certificate, key *ecdsa.PrivateKey, payload []byte, format provenance.ObjectFormat, o TagOptions) []byte {
	t.Helper()
	sig := s.SigstoreSignatureOver(t, leaf, key, payload, o)
	return JoinCommit(payload, CommitHeader{Format: format, Signature: sig})
}

// SigstoreSignatureOver returns the PEM-armored gitsign CMS signature
// over payload.
func (s *Sigstore) SigstoreSignatureOver(t testing.TB, leaf *x509.Certificate, key *ecdsa.PrivateKey, payload []byte, o TagOptions) []byte {
	t.Helper()
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("provtest: the leaf's key is %T, not ECDSA", leaf.PublicKey)
	}
	if !pub.Equal(&key.PublicKey) {
		t.Fatal("provtest: the key is not the leaf's")
	}
	if o.NoEntry && o.Shape != nil {
		t.Fatal("provtest: NoEntry and Shape conflict")
	}
	oidData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEmbedded := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 3, 1}
	der := signCMS(t, payload, true, oidData, []*x509.Certificate{leaf}, key, func(signedAttrsDER, sigBytes []byte) (asn1.ObjectIdentifier, []byte) {
		if o.NoEntry {
			return nil, nil
		}
		var entry *TransparencyLogEntry
		if o.Shape != nil {
			entry = o.Shape(signedAttrsDER, sigBytes)
			if entry == nil {
				t.Fatal("provtest: the shape returned no entry; NoEntry embeds none")
			}
		} else {
			body, err := provenance.HashedRekordBody(context.Background(), signedAttrsDER, sigBytes, leaf)
			if err != nil {
				t.Fatalf("provtest: entry body: %v", err)
			}
			entry = s.LogEntryWith(t, leaf, body, o.Entry)
		}
		entryNoBody := *entry
		entryNoBody.CanonicalizedBody = nil
		return oidEmbedded, encodeLogEntryProto(&entryNoBody)
	}, nil)
	return pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})
}

// CosignSignPredicateType is the predicate type cosign's sign writes.
const CosignSignPredicateType = "https://sigstore.dev/cosign/sign/v1"

// SimpleSigningType is the in-band marker of a simple-signing payload.
const SimpleSigningType = "cosign container image signature"

// BundleOptions shape a synthetic Sigstore Bundle v0.3.
type BundleOptions struct {
	Predicate                 string
	NoPromise                 bool
	NoTimestamp, NoEntry      bool
	TwoSignatures, TwoEntries bool
	TimestampBy               *Sigstore
	ExtraTimestampBy          *Sigstore
	TimestampAt               time.Time
	Entry                     EntryOptions
	MediaType                 string
}

// Bundle builds a keyless Sigstore Bundle v0.3 for digest.
func (s *Sigstore) Bundle(t testing.TB, digest, subject, issuer string, o BundleOptions) provenance.SigstoreBundle {
	t.Helper()
	predicate := o.Predicate
	if predicate == "" {
		predicate = CosignSignPredicateType
	}
	leaf, key := s.Leaf(t, subject, issuer)
	stmt := Statement(t, digest, predicate)
	const payloadType = "application/vnd.in-toto+json"
	pae := buildPAE(payloadType, stmt)
	paeHash := sha256.Sum256(pae)
	sig, err := ecdsa.SignASN1(rand.Reader, key, paeHash[:])
	if err != nil {
		t.Fatal(err)
	}

	mediaType := "application/vnd.dev.sigstore.bundle.v0.3+json"
	if o.MediaType != "" {
		mediaType = o.MediaType
	}
	vm := map[string]any{
		"certificate": map[string]any{
			"rawBytes": base64.StdEncoding.EncodeToString(leaf.Raw),
		},
	}
	if !o.NoEntry {
		dsseBody := buildDSSEV001Body(t, payloadType, stmt, sig, leaf)
		tle := s.LogEntryWith(t, leaf, dsseBody, o.Entry)
		if o.NoPromise {
			tle.SignedEntryTimestamp = nil
		}
		entryJSON := logEntryToBundleJSON(tle)
		entries := []map[string]any{entryJSON}
		if o.TwoEntries {
			entries = append(entries, entryJSON)
		}
		vm["tlogEntries"] = entries
	}
	if !o.NoTimestamp {
		by := s
		if o.TimestampBy != nil {
			by = o.TimestampBy
		}
		tsAt := o.TimestampAt
		if tsAt.IsZero() {
			tsAt = o.Entry.IntegratedAt
		}
		tsr := by.TimestampResponse(t, sig, signedTimeFor(t, tsAt, leaf))
		tsList := []map[string]any{{"signedTimestamp": base64.StdEncoding.EncodeToString(tsr)}}
		if o.ExtraTimestampBy != nil {
			extra := o.ExtraTimestampBy.TimestampResponse(t, sig, signedTimeFor(t, tsAt, leaf))
			tsList = append(tsList, map[string]any{"signedTimestamp": base64.StdEncoding.EncodeToString(extra)})
		}
		vm["timestampVerificationData"] = map[string]any{"rfc3161Timestamps": tsList}
	}

	sigs := []map[string]any{{"sig": base64.StdEncoding.EncodeToString(sig)}}
	if o.TwoSignatures {
		sigs = append(sigs, map[string]any{"sig": base64.StdEncoding.EncodeToString(sig)})
	}
	bundleDoc := map[string]any{
		"mediaType":            mediaType,
		"verificationMaterial": vm,
		"dsseEnvelope": map[string]any{
			"payload":     base64.StdEncoding.EncodeToString(stmt),
			"payloadType": payloadType,
			"signatures":  sigs,
		},
	}
	raw, err := json.Marshal(bundleDoc)
	if err != nil {
		t.Fatal(err)
	}
	return provenance.SigstoreBundle{JSON: raw}
}

// Statement builds an in-toto v1 Statement JSON document naming digest
// under predicate.
func Statement(t testing.TB, digest, predicate string) []byte {
	t.Helper()
	alg, h, ok := strings.Cut(digest, ":")
	if !ok || alg == "" || h == "" {
		t.Fatalf("provtest: digest %q is not <algorithm>:<hex>", digest)
	}
	doc := map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []map[string]any{{
			"digest": map[string]string{alg: h},
		}},
		"predicateType": predicate,
		"predicate":     map[string]any{},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// EnvelopeOptions shape a synthetic cosign SimpleSigningEnvelope.
type EnvelopeOptions struct {
	NoRekorBundle, Timestamp bool
	TimestampBy              *Sigstore
	WithChain                bool
	NamedDigest, PayloadType string
	IntegratedAt             time.Time
}

// Envelope builds a keyless cosign SimpleSigningEnvelope for digest.
func (s *Sigstore) Envelope(t testing.TB, digest, subject, issuer string, o EnvelopeOptions) provenance.SimpleSigningEnvelope {
	t.Helper()
	named := o.NamedDigest
	if named == "" {
		named = digest
	}
	ptype := o.PayloadType
	if ptype == "" {
		ptype = SimpleSigningType
	}
	doc := map[string]any{
		"critical": map[string]any{
			"identity": map[string]any{"docker-reference": "registry.example.com/image"},
			"image":    map[string]any{"docker-manifest-digest": named},
			"type":     ptype,
		},
		"optional": nil,
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := s.Leaf(t, subject, issuer)
	payloadHash := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, key, payloadHash[:])
	if err != nil {
		t.Fatal(err)
	}
	e := provenance.SimpleSigningEnvelope{
		Payload:     payload,
		Signature:   base64.StdEncoding.EncodeToString(sig),
		Certificate: PEM(t, leaf),
	}
	if o.WithChain {
		e.Chain = PEM(t, s.intermediate)
	}
	if !o.NoRekorBundle {
		body, err := provenance.HashedRekordBody(context.Background(), payload, sig, leaf)
		if err != nil {
			t.Fatal(err)
		}
		at := signedTimeFor(t, o.IntegratedAt, leaf)
		set, rp := s.signEntry(t, body, at, 7)
		rb, err := json.Marshal(map[string]any{
			"SignedEntryTimestamp": set,
			"Payload": map[string]any{
				"body":           rp.Body,
				"integratedTime": rp.IntegratedTime,
				"logIndex":       rp.LogIndex,
				"logID":          rp.LogID,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		e.RekorBundle = string(rb)
	}
	if o.Timestamp {
		by := s
		if o.TimestampBy != nil {
			by = o.TimestampBy
		}
		tsr := by.TimestampResponse(t, sig, signedTimeFor(t, o.IntegratedAt, leaf))
		ts, err := json.Marshal(map[string]any{"SignedRFC3161Timestamp": tsr})
		if err != nil {
			t.Fatal(err)
		}
		e.RFC3161Timestamp = string(ts)
	}
	return e
}

// CommitHeader names a signature header ("gpgsig" for SHA1,
// "gpgsig-sha256" for SHA256) to embed in a raw commit object.
type CommitHeader struct {
	Format    provenance.ObjectFormat
	Signature []byte
}

// JoinCommit inserts one or more unfolded signature blocks as folded
// commit headers immediately before payload's blank separator line.
func JoinCommit(payload []byte, sigs ...CommitHeader) []byte {
	var hdrBuf bytes.Buffer
	for _, s := range sigs {
		hdrName := "gpgsig"
		if s.Format == provenance.SHA256 {
			hdrName = "gpgsig-sha256"
		}
		for i, line := range bytes.SplitAfter(s.Signature, []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			if i == 0 {
				hdrBuf.WriteString(hdrName)
			}
			hdrBuf.WriteByte(' ')
			hdrBuf.Write(line)
			if line[len(line)-1] != '\n' {
				hdrBuf.WriteByte('\n')
			}
		}
	}
	insertAt := len(payload)
	if sep := bytes.Index(payload, []byte("\n\n")); sep >= 0 {
		insertAt = sep + 1
	} else if len(payload) > 0 && payload[0] == '\n' {
		insertAt = 0
	}
	out := make([]byte, 0, len(payload)+hdrBuf.Len())
	out = append(out, payload[:insertAt]...)
	out = append(out, hdrBuf.Bytes()...)
	out = append(out, payload[insertAt:]...)
	return out
}

// JoinTag appends one or more in-body signature blocks to payload.
func JoinTag(payload []byte, inBody ...[]byte) []byte {
	out := append([]byte(nil), payload...)
	for _, b := range inBody {
		out = append(out, b...)
	}
	return out
}

func buildPAE(payloadType string, payload []byte) []byte {
	return append([]byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "), payload...)
}

func buildDSSEV001Body(t testing.TB, payloadType string, payload, sig []byte, leaf *x509.Certificate) []byte {
	t.Helper()
	envJSON, err := json.Marshal(map[string]any{
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"payloadType": payloadType,
		"signatures":  []map[string]any{{"sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	envHash := sha256.Sum256(envJSON)
	payloadHash := sha256.Sum256(payload)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	// Fields are emitted in alphabetical key order for JCS canonical form.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{
		"apiVersion": "0.0.1",
		"kind":       "dsse",
		"spec": map[string]any{
			"envelopeHash": map[string]any{
				"algorithm": "sha256",
				"value":     hex.EncodeToString(envHash[:]),
			},
			"payloadHash": map[string]any{
				"algorithm": "sha256",
				"value":     hex.EncodeToString(payloadHash[:]),
			},
			"signatures": []map[string]any{{
				"signature": base64.StdEncoding.EncodeToString(sig),
				"verifier":  base64.StdEncoding.EncodeToString(certPEM),
			}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func logEntryToBundleJSON(e *TransparencyLogEntry) map[string]any {
	hashes := make([]string, 0, len(e.Hashes))
	for _, h := range e.Hashes {
		hashes = append(hashes, base64.StdEncoding.EncodeToString(h))
	}
	out := map[string]any{
		"logIndex": strconv.FormatInt(e.LogIndex, 10),
		"logId": map[string]any{
			"keyId": base64.StdEncoding.EncodeToString(e.LogID),
		},
		"kindVersion": map[string]any{
			"kind":    e.Kind,
			"version": e.Version,
		},
		"integratedTime": strconv.FormatInt(e.IntegratedTime, 10),
		"inclusionProof": map[string]any{
			"logIndex": strconv.FormatInt(e.InclusionLogIndex, 10),
			"rootHash": base64.StdEncoding.EncodeToString(e.RootHash),
			"treeSize": strconv.FormatInt(e.TreeSize, 10),
			"hashes":   hashes,
			"checkpoint": map[string]any{
				"envelope": e.Checkpoint,
			},
		},
		"canonicalizedBody": base64.StdEncoding.EncodeToString(e.CanonicalizedBody),
	}
	if len(e.SignedEntryTimestamp) > 0 {
		out["inclusionPromise"] = map[string]any{
			"signedEntryTimestamp": base64.StdEncoding.EncodeToString(e.SignedEntryTimestamp),
		}
	}
	return out
}

func encodeLogEntryProto(e *TransparencyLogEntry) []byte {
	varintField := func(dst []byte, num uint64, v uint64) []byte {
		if v == 0 {
			return dst
		}
		dst = binary.AppendUvarint(dst, (num<<3)|0)
		return binary.AppendUvarint(dst, v)
	}
	bytesField := func(dst []byte, num uint64, b []byte) []byte {
		if len(b) == 0 {
			return dst
		}
		dst = binary.AppendUvarint(dst, (num<<3)|2)
		dst = binary.AppendUvarint(dst, uint64(len(b)))
		return append(dst, b...)
	}
	var out []byte
	out = varintField(out, 1, uint64(e.LogIndex))
	if len(e.LogID) > 0 {
		out = bytesField(out, 2, bytesField(nil, 1, e.LogID))
	}
	if e.Kind != "" || e.Version != "" {
		kv := bytesField(nil, 1, []byte(e.Kind))
		kv = bytesField(kv, 2, []byte(e.Version))
		out = bytesField(out, 3, kv)
	}
	out = varintField(out, 4, uint64(e.IntegratedTime))
	if len(e.SignedEntryTimestamp) > 0 {
		out = bytesField(out, 5, bytesField(nil, 1, e.SignedEntryTimestamp))
	}
	var p []byte
	p = varintField(p, 1, uint64(e.InclusionLogIndex))
	p = bytesField(p, 2, e.RootHash)
	p = varintField(p, 3, uint64(e.TreeSize))
	for _, h := range e.Hashes {
		p = bytesField(p, 4, h)
	}
	if e.Checkpoint != "" {
		p = bytesField(p, 5, bytesField(nil, 1, []byte(e.Checkpoint)))
	}
	out = bytesField(out, 6, p)
	out = bytesField(out, 7, e.CanonicalizedBody)
	return out
}

// signCMS builds a DER CMS ContentInfo(SignedData) signed by chain[0] + signer.
func signCMS(
	t testing.TB,
	content []byte,
	detached bool,
	contentType asn1.ObjectIdentifier,
	chain []*x509.Certificate,
	signer crypto.Signer,
	unsignedAttrHook func(signedAttrsDER, sig []byte) (asn1.ObjectIdentifier, []byte),
	extraSignedAttrs []asn1.RawValue,
) []byte {
	t.Helper()
	leaf := chain[0]
	digest := sha256.Sum256(content)

	ctVal, err := asn1.Marshal(contentType)
	if err != nil {
		t.Fatal(err)
	}
	mdVal, err := asn1.Marshal(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	type attr struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue `asn1:"set"`
	}
	a1, err := asn1.Marshal(attr{
		Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3},
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctVal},
	})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := asn1.Marshal(attr{
		Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4},
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdVal},
	})
	if err != nil {
		t.Fatal(err)
	}
	attrElems := [][]byte{a1, a2}
	for _, ex := range extraSignedAttrs {
		attrElems = append(attrElems, ex.FullBytes)
	}
	// DER SET OF ordering sorts elements lexicographically by encoded bytes.
	slices.SortFunc(attrElems, bytes.Compare)
	var attrsConcat []byte
	for _, e := range attrElems {
		attrsConcat = append(attrsConcat, e...)
	}

	signedAttrsSetDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      attrsConcat,
	})
	if err != nil {
		t.Fatal(err)
	}

	var sigAlgOID asn1.ObjectIdentifier
	var sigBytes []byte
	switch signer.Public().(type) {
	case *ecdsa.PublicKey:
		sigAlgOID = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
		saHash := sha256.Sum256(signedAttrsSetDER)
		sigBytes, err = signer.Sign(rand.Reader, saHash[:], crypto.SHA256)
	case ed25519.PublicKey:
		sigAlgOID = asn1.ObjectIdentifier{1, 3, 101, 112}
		sigBytes, err = signer.Sign(rand.Reader, signedAttrsSetDER, crypto.Hash(0))
	case *rsa.PublicKey:
		sigAlgOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
		saHash := sha256.Sum256(signedAttrsSetDER)
		sigBytes, err = signer.Sign(rand.Reader, saHash[:], crypto.SHA256)
	default:
		t.Fatalf("unsupported CMS signer key %T", signer.Public())
	}
	if err != nil {
		t.Fatal(err)
	}

	var unsignedRaw asn1.RawValue
	if unsignedAttrHook != nil {
		uOID, uOctets := unsignedAttrHook(signedAttrsSetDER, sigBytes)
		if len(uOID) > 0 {
			octDER, err := asn1.Marshal(uOctets)
			if err != nil {
				t.Fatal(err)
			}
			uaDER, err := asn1.Marshal(attr{
				Type:   uOID,
				Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: octDER},
			})
			if err != nil {
				t.Fatal(err)
			}
			unsignedRaw = asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        1,
				IsCompound: true,
				Bytes:      uaDER,
			}
		}
	}

	sidDER, err := asn1.Marshal(struct {
		Issuer       asn1.RawValue
		SerialNumber *big.Int
	}{
		Issuer:       asn1.RawValue{FullBytes: leaf.RawIssuer},
		SerialNumber: leaf.SerialNumber,
	})
	if err != nil {
		t.Fatal(err)
	}
	sha256Alg := pkix.AlgorithmIdentifier{
		Algorithm:  asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1},
		Parameters: asn1.NullRawValue,
	}
	siStruct := struct {
		Version            int
		SID                asn1.RawValue
		DigestAlgorithm    pkix.AlgorithmIdentifier
		SignedAttrs        asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          []byte
		UnsignedAttrs      asn1.RawValue `asn1:"optional"`
	}{
		Version:         1,
		SID:             asn1.RawValue{FullBytes: sidDER},
		DigestAlgorithm: sha256Alg,
		SignedAttrs: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      attrsConcat,
		},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: sigAlgOID},
		Signature:          sigBytes,
		UnsignedAttrs:      unsignedRaw,
	}
	siDER, err := asn1.Marshal(siStruct)
	if err != nil {
		t.Fatal(err)
	}

	var certsBytes []byte
	for _, c := range chain {
		certsBytes = append(certsBytes, c.Raw...)
	}

	type encapCI struct {
		EContentType asn1.ObjectIdentifier
		EContent     asn1.RawValue `asn1:"optional"`
	}
	eci := encapCI{EContentType: contentType}
	if !detached {
		octDER, err := asn1.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}
		eci.EContent = asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      octDER,
		}
	}
	algDER, err := asn1.Marshal(sha256Alg)
	if err != nil {
		t.Fatal(err)
	}
	sdVersion := 1
	if !contentType.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}) {
		sdVersion = 3
	}
	sdDER, err := asn1.Marshal(struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo encapCI
		Certificates     asn1.RawValue `asn1:"optional"`
		SignerInfos      asn1.RawValue
	}{
		Version: sdVersion,
		DigestAlgorithms: asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSet,
			IsCompound: true,
			Bytes:      algDER,
		},
		EncapContentInfo: eci,
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      certsBytes,
		},
		SignerInfos: asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSet,
			IsCompound: true,
			Bytes:      siDER,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ciDER, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ciDER
}

func ecdsaKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t testing.TB, template, parent *x509.Certificate, pub any, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
