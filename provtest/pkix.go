package provtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/greatliontech/provenance"
)

// PKIXKey is a PKIX SubjectPublicKeyInfo key pair that signs OCI image
// carriers (SigstoreBundle and SimpleSigningEnvelope) as cosign's
// key-based signing mode does.
type PKIXKey struct {
	signer      crypto.Signer
	spkiDER     []byte
	fingerprint string
}

// NewPKIXKey creates an ECDSA P-256 PKIX key pair.
func NewPKIXKey(t testing.TB) *PKIXKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pkixKeyFrom(t, priv)
}

// NewPKIXEd25519Key creates an Ed25519 PKIX key pair.
func NewPKIXEd25519Key(t testing.TB) *PKIXKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pkixKeyFrom(t, priv)
}

// NewPKIXRSAKey creates a 2048-bit RSA PKIX key pair.
func NewPKIXRSAKey(t testing.TB) *PKIXKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pkixKeyFrom(t, priv)
}

func pkixKeyFrom(t testing.TB, signer crypto.Signer) *PKIXKey {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return &PKIXKey{
		signer:      signer,
		spkiDER:     der,
		fingerprint: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// Public returns the PEM-armored PUBLIC KEY block.
func (k *PKIXKey) Public() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: k.spkiDER}))
}

// Fingerprint returns "sha256:<hex>" of the canonical SPKI DER.
func (k *PKIXKey) Fingerprint() string { return k.fingerprint }

// PKIXCarrierOptions shape key-signed OCI carriers away from defaults.
type PKIXCarrierOptions struct {
	Predicate     string
	NamedDigest   string
	PayloadType   string
	TwoSignatures bool
	MediaType     string
}

func (k *PKIXKey) signMessage(t testing.TB, message []byte) []byte {
	t.Helper()
	switch pub := k.signer.Public().(type) {
	case *ecdsa.PublicKey:
		var digest []byte
		var h crypto.Hash
		switch pub.Curve {
		case elliptic.P256():
			sum := sha256.Sum256(message)
			digest, h = sum[:], crypto.SHA256
		case elliptic.P384():
			sum := sha512.Sum384(message)
			digest, h = sum[:], crypto.SHA384
		case elliptic.P521():
			sum := sha512.Sum512(message)
			digest, h = sum[:], crypto.SHA512
		default:
			t.Fatalf("unsupported ECDSA curve %v", pub.Curve)
		}
		sig, err := k.signer.Sign(rand.Reader, digest, h)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case ed25519.PublicKey:
		sig, err := k.signer.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case *rsa.PublicKey:
		sum := sha256.Sum256(message)
		sig, err := k.signer.Sign(rand.Reader, sum[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	default:
		t.Fatalf("unsupported key %T", pub)
		return nil
	}
}

// Bundle builds a key-signed Sigstore Bundle v0.3 for digest.
func (k *PKIXKey) Bundle(t testing.TB, digest string, o PKIXCarrierOptions) provenance.SigstoreBundle {
	t.Helper()
	predicate := o.Predicate
	if predicate == "" {
		predicate = CosignSignPredicateType
	}
	named := o.NamedDigest
	if named == "" {
		named = digest
	}
	stmt := Statement(t, named, predicate)
	const payloadType = "application/vnd.in-toto+json"
	pae := buildPAE(payloadType, stmt)
	sig := k.signMessage(t, pae)
	mediaType := "application/vnd.dev.sigstore.bundle.v0.3+json"
	if o.MediaType != "" {
		mediaType = o.MediaType
	}
	sigs := []map[string]any{{"sig": base64.StdEncoding.EncodeToString(sig)}}
	if o.TwoSignatures {
		sigs = append(sigs, map[string]any{"sig": base64.StdEncoding.EncodeToString(sig)})
	}
	sum := sha256.Sum256(k.spkiDER)
	doc := map[string]any{
		"mediaType": mediaType,
		"verificationMaterial": map[string]any{
			"publicKey": map[string]any{
				"hint": base64.StdEncoding.EncodeToString(sum[:]),
			},
		},
		"dsseEnvelope": map[string]any{
			"payload":     base64.StdEncoding.EncodeToString(stmt),
			"payloadType": payloadType,
			"signatures":  sigs,
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return provenance.SigstoreBundle{JSON: raw}
}

// Envelope builds a key-signed cosign SimpleSigningEnvelope for digest.
func (k *PKIXKey) Envelope(t testing.TB, digest string, o PKIXCarrierOptions) provenance.SimpleSigningEnvelope {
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
	sig := k.signMessage(t, payload)
	return provenance.SimpleSigningEnvelope{
		Payload:   payload,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
}
