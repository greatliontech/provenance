package provenance

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/ssh"
)

// PinnedKey is a public key the caller hands in for a verification —
// an OpenPGP or SSH public key for git objects, or a PKIX public key
// for OCI image carriers — verified against directly, never looked up
// (REQ-verify-pinned-key, REQ-image-pinned-key). It is made by
// ParsePinnedKey alone: its fingerprint is derived from the parsed key
// there, so a key and a fingerprint that disagree cannot be built.
type PinnedKey struct {
	kind        SignatureKind
	fingerprint string
	ssh         ssh.PublicKey
	pgp         *openpgp.Entity
	pkix        crypto.PublicKey
}

func (k PinnedKey) valid() bool {
	if k.fingerprint == "" {
		return false
	}
	switch k.kind {
	case SSH:
		return k.ssh != nil
	case OpenPGP:
		return k.pgp != nil
	case PKIX:
		return k.pkix != nil
	default:
		return false
	}
}

// Kind is the signature kind the key verifies: OpenPGP, SSH, or PKIX.
func (k PinnedKey) Kind() SignatureKind { return k.kind }

// Fingerprint is the key's fingerprint as its kind spells it. For an
// OpenPGP key, it is the primary key's fingerprint as uppercase hex. For an
// SSH key, it is OpenSSH's SHA-256 form ("SHA256:" and the unpadded base64
// of the hash of the key's wire form). For a PKIX key, it is "sha256:<hex>"
// of its canonical DER SubjectPublicKeyInfo bytes.
func (k PinnedKey) Fingerprint() string { return k.fingerprint }

// ParsePinnedKey reads a public key of the kind (OpenPGP, SSH, or PKIX).
func ParsePinnedKey(kind SignatureKind, key string) (PinnedKey, error) {
	switch kind {
	case SSH:
		return parseSSHKey(key)
	case OpenPGP:
		return parseOpenPGPKey(key)
	case PKIX:
		return parsePKIXKey(key)
	}
	return PinnedKey{}, fmt.Errorf("provenance: %q is no pinned key kind", kind)
}

func parsePKIXKey(armored string) (PinnedKey, error) {
	const what = "the PKIX public key"
	text := []byte(strings.ReplaceAll(strings.TrimLeft(armored, asciiSpace), "\r\n", "\n"))
	label, err := armorLabel(text, what)
	if err != nil {
		return PinnedKey{}, err
	}
	if strings.Contains(label, "PRIVATE KEY") {
		return PinnedKey{}, errors.New("provenance: PKIX public key: a private key is no pinned key")
	}
	if label != pkixKeyLabel {
		return PinnedKey{}, fmt.Errorf("provenance: PKIX public key: a block labelled %q", label)
	}
	if err := oneArmoredBlock(text, label, what); err != nil {
		return PinnedKey{}, err
	}
	for i, line := range bytes.Split(text, []byte("\n")) {
		if i == 0 {
			continue
		}
		if bytes.HasPrefix(line, []byte(armorEnd)) {
			break
		}
		if len(line) == 0 || !bytes.Equal(line, bytes.TrimSpace(line)) {
			return PinnedKey{}, fmt.Errorf("provenance: PKIX public key: line %d of the PEM block is blank or padded", i+1)
		}
	}
	blk, _ := pem.Decode(text)
	if blk == nil {
		return PinnedKey{}, errors.New("provenance: PKIX public key: body does not decode as PEM")
	}
	if len(blk.Headers) != 0 {
		return PinnedKey{}, errors.New("provenance: PKIX public key: armor carries header lines")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return PinnedKey{}, fmt.Errorf("provenance: PKIX public key: %w", err)
	}
	if _, err := defaultPublicKeyHash(pub); err != nil {
		return PinnedKey{}, fmt.Errorf("provenance: PKIX public key: %w", err)
	}
	canonicalDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return PinnedKey{}, fmt.Errorf("provenance: PKIX public key: %w", err)
	}
	sum := sha256.Sum256(canonicalDER)
	return PinnedKey{
		kind:        PKIX,
		fingerprint: "sha256:" + hex.EncodeToString(sum[:]),
		pkix:        pub,
	}, nil
}

func parseOpenPGPKey(armored string) (PinnedKey, error) {
	const what = "the OpenPGP public key"
	text := []byte(strings.ReplaceAll(strings.TrimLeft(armored, asciiSpace), "\r\n", "\n"))
	label, err := armorLabel(text, what)
	if err != nil {
		return PinnedKey{}, err
	}
	switch label {
	case openpgp.PublicKeyType:
	case openpgp.PrivateKeyType:
		return PinnedKey{}, errors.New("provenance: OpenPGP public key: a private key is no pinned key")
	default:
		return PinnedKey{}, fmt.Errorf("provenance: OpenPGP public key: a block labelled %q", label)
	}
	if err := oneArmoredBlock(text, label, what); err != nil {
		return PinnedKey{}, err
	}
	body, err := armorBody(text)
	if err != nil {
		return PinnedKey{}, fmt.Errorf("provenance: OpenPGP public key: %w", err)
	}
	ps, err := readPackets(body, true)
	if err != nil {
		return PinnedKey{}, fmt.Errorf("provenance: OpenPGP public key: %w", err)
	}
	primaries := 0
	for _, p := range ps {
		switch p := p.(type) {
		case *packet.PublicKey:
			if !p.IsSubkey {
				primaries++
			}
		case *packet.PrivateKey:
			if p.IsSubkey {
				return PinnedKey{}, errors.New("provenance: OpenPGP public key: a private subkey is no pinned key's")
			}
			return PinnedKey{}, errors.New("provenance: OpenPGP public key: a private key is no pinned key")
		}
	}
	if len(ps) == 0 {
		return PinnedKey{}, errors.New("provenance: OpenPGP public key: the block holds no packet")
	}
	if pk, ok := ps[0].(*packet.PublicKey); !ok || pk.IsSubkey {
		return PinnedKey{}, errors.New("provenance: OpenPGP public key: the first packet is no primary key")
	}
	if primaries != 1 {
		return PinnedKey{}, fmt.Errorf("provenance: OpenPGP public key: %d keys in the block, want one", primaries)
	}
	e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(body)))
	if err != nil {
		return PinnedKey{}, fmt.Errorf("provenance: OpenPGP public key: %w", err)
	}
	return PinnedKey{kind: OpenPGP, fingerprint: openPGPFingerprint(e.PrimaryKey), pgp: e}, nil
}

func readPackets(body []byte, passOverCertifications bool) ([]packet.Packet, error) {
	var ps []packet.Packet
	for i := 0; i < len(body); {
		tag, header, length, err := packetExtent(body[i:])
		if err != nil {
			return nil, err
		}
		raw := body[i : i+header+length]
		i += header + length
		p, err := packet.Read(bytes.NewReader(raw))
		if err != nil {
			if _, unsupported := err.(pgperrors.UnsupportedError); unsupported && passOverCertifications && tag == packetTagSignature {
				if t, ok := signatureTypeOf(raw[header:]); ok && isCertification(t) {
					continue
				}
			}
			return nil, err
		}
		ps = append(ps, p)
	}
	return ps, nil
}

const packetTagSignature = 2

func packetExtent(b []byte) (tag byte, header, length int, err error) {
	if len(b) == 0 || b[0]&0x80 == 0 {
		return 0, 0, 0, errors.New("provenance: OpenPGP packet header malformed")
	}
	var bodyLen uint64
	be := func(bs []byte) uint64 {
		var n uint64
		for _, c := range bs {
			n = n<<8 | uint64(c)
		}
		return n
	}
	if b[0]&0x40 == 0 {
		tag = (b[0] >> 2) & 0x0f
		switch b[0] & 0x03 {
		case 0:
			header = 2
		case 1:
			header = 3
		case 2:
			header = 5
		default:
			return 0, 0, 0, errors.New("provenance: OpenPGP packet of indeterminate length")
		}
		if len(b) < header {
			return 0, 0, 0, errors.New("provenance: OpenPGP packet truncated")
		}
		bodyLen = be(b[1:header])
	} else {
		tag = b[0] & 0x3f
		if len(b) < 2 {
			return 0, 0, 0, errors.New("provenance: OpenPGP packet truncated")
		}
		switch {
		case b[1] < 192:
			header, bodyLen = 2, uint64(b[1])
		case b[1] < 224:
			if len(b) < 3 {
				return 0, 0, 0, errors.New("provenance: OpenPGP packet truncated")
			}
			header, bodyLen = 3, (uint64(b[1])-192)<<8+uint64(b[2])+192
		case b[1] == 255:
			if len(b) < 6 {
				return 0, 0, 0, errors.New("provenance: OpenPGP packet truncated")
			}
			header, bodyLen = 6, be(b[2:6])
		default:
			return 0, 0, 0, errors.New("provenance: OpenPGP packet of partial length")
		}
	}
	if bodyLen > uint64(len(b)-header) {
		return 0, 0, 0, errors.New("provenance: OpenPGP packet truncated")
	}
	return tag, header, int(bodyLen), nil
}

func signatureTypeOf(body []byte) (packet.SignatureType, bool) {
	if len(body) == 0 {
		return 0, false
	}
	at := 1
	if body[0] == 3 {
		at = 2
	}
	if len(body) <= at {
		return 0, false
	}
	return packet.SignatureType(body[at]), true
}

func isCertification(t packet.SignatureType) bool {
	return t >= packet.SigTypeGenericCert && t <= packet.SigTypePositiveCert
}

func armorBody(text []byte) ([]byte, error) {
	if err := linesAsWritten(text); err != nil {
		return nil, err
	}
	blk, err := armor.Decode(bytes.NewReader(text))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(blk.Body)
}

func linesAsWritten(text []byte) error {
	inBody := false
	seenChecksum := false
	sawFooter := false
	for i, line := range bytes.Split(text, []byte("\n")) {
		if bytes.HasPrefix(line, []byte(armorEnd)) {
			sawFooter = true
			break
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		trimmed := bytes.TrimSpace(line)
		switch {
		case i == 0:
		case bytes.HasPrefix(trimmed, []byte(armorBegin)):
			return fmt.Errorf("line %d of the armored block is a second armor header line", i+1)
		case !inBody:
			inBody = len(trimmed) == 0
			if !inBody && !bytes.Contains(line, []byte(":")) {
				return fmt.Errorf("line %d of the armored block is no armor header line", i+1)
			}
		case len(line) == 0:
			return fmt.Errorf("line %d of the armored block is blank", i+1)
		case !bytes.Equal(line, trimmed):
			return fmt.Errorf("line %d of the armored block has a blank edge", i+1)
		case seenChecksum:
			return fmt.Errorf("line %d of the armored block follows the armor checksum", i+1)
		case len(line) == 5 && line[0] == '=':
			dec, err := base64.RawStdEncoding.DecodeString(string(line[1:]))
			if err != nil || len(dec) != 3 {
				return fmt.Errorf("line %d of the armored block has a malformed armor checksum", i+1)
			}
			seenChecksum = true
		}
	}
	if !sawFooter {
		return errors.New("armored block has no footer line")
	}
	if !inBody {
		return errors.New("armored block has no body")
	}
	return nil
}

func openPGPFingerprint(pk *packet.PublicKey) string {
	return strings.ToUpper(hex.EncodeToString(pk.Fingerprint))
}

func parseSSHKey(line string) (PinnedKey, error) {
	line = strings.TrimRight(line, " \t\r\n")
	if strings.ContainsAny(line, "\r\n") {
		return PinnedKey{}, errors.New("provenance: SSH public key: more than one line")
	}
	if first, _ := utf8.DecodeRuneInString(line); line == "" || unicode.IsSpace(first) || first == '#' {
		return PinnedKey{}, errors.New("provenance: SSH public key: not a public key line")
	}
	pk, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return PinnedKey{}, fmt.Errorf("provenance: SSH public key: %w", err)
	}
	if len(options) != 0 {
		return PinnedKey{}, errors.New("provenance: SSH public key: an authorized_keys line with options is no public key")
	}
	if _, isCert := pk.(*ssh.Certificate); isCert {
		return PinnedKey{}, errors.New("provenance: SSH public key: a certificate is no pinned key")
	}
	if pk.Type() == ssh.KeyAlgoDSA {
		return PinnedKey{}, errors.New("provenance: SSH public key: DSA keys are refused")
	}
	if ck, ok := pk.(ssh.CryptoPublicKey); ok {
		if rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && rk.N.BitLen() < sshRSAMinimumBits {
			return PinnedKey{}, fmt.Errorf("provenance: SSH public key: an RSA key of %d bits is under OpenSSH's minimum", rk.N.BitLen())
		}
	}
	return PinnedKey{kind: SSH, fingerprint: ssh.FingerprintSHA256(pk), ssh: pk}, nil
}

const sshRSAMinimumBits = 1024

// ErrUnpinnedKey marks a signature the pinned keys do not vouch for
// (REQ-verify-pinned-key, REQ-image-pinned-key).
const ErrUnpinnedKey Error = "provenance: the signature is by no pinned key"

// VerifiedKey is the proven outcome of a pinned-key verification: the
// kind and fingerprint of the pinned key that verified the signature,
// and, for an image carrier, the canonical "<algorithm>:<hex>" digest
// verified (empty for a git object).
type VerifiedKey struct {
	Kind        SignatureKind
	Fingerprint string
	Digest      string
}

// VerifyPinned verifies a git object's OpenPGP or SSH signature against
// the pinned keys and no other, offline and without transparency
// (REQ-verify-pinned-key).
func VerifyPinned(obj Object, keys []PinnedKey) (*VerifiedKey, error) {
	if err := obj.validate(); err != nil {
		return nil, err
	}
	payload, sig, err := splitSignature(obj)
	if err != nil {
		return nil, err
	}
	return verifyPinnedBytes(payload, sig, keys)
}

func verifyPinnedBytes(payload, sig []byte, keys []PinnedKey) (*VerifiedKey, error) {
	kind, err := signatureFrame(sig)
	if err != nil {
		return nil, err
	}
	switch kind {
	case SSH:
		return verifySSH(payload, sig, keys)
	case OpenPGP:
		return verifyOpenPGP(payload, sig, keys)
	}
	return nil, fmt.Errorf("%w: a %s signature, verified against a trusted root", ErrSignatureKind, kind)
}

// VerifyImagePinned verifies a key-signed OCI image carrier
// (SigstoreBundle or SimpleSigningEnvelope) over digest against caller
// pinned PKIX public keys, offline and without transparency
// (REQ-image-pinned-key).
func VerifyImagePinned(digest string, carrier ImageCarrier, keys []PinnedKey) (*VerifiedKey, error) {
	alg, sum, err := parseDigest(digest)
	if err != nil {
		return nil, err
	}
	carrier, err = carrierValue(carrier)
	if err != nil {
		return nil, err
	}
	canonicalDigest := alg + ":" + hex.EncodeToString(sum)
	switch c := carrier.(type) {
	case SigstoreBundle:
		return verifyImageBundlePinned(c, alg, sum, canonicalDigest, keys)
	case SimpleSigningEnvelope:
		return verifyImageEnvelopePinned(c, alg, sum, canonicalDigest, keys)
	default:
		return nil, fmt.Errorf("provenance: image carrier %T is neither a sigstore bundle nor a simple-signing envelope", carrier)
	}
}

func pinnedPKIXKeys(keys []PinnedKey) ([]PinnedKey, error) {
	var out []PinnedKey
	for _, k := range keys {
		if k.kind == PKIX {
			if !k.valid() {
				return nil, errors.New("provenance: uninitialized PKIX pinned key")
			}
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no pinned key of kind pkix", ErrUnpinnedKey)
	}
	return out, nil
}

func verifyImageBundlePinned(b SigstoreBundle, alg string, sum []byte, canonicalDigest string, keys []PinnedKey) (*VerifiedKey, error) {
	sb, err := parseBundleJSON(b.JSON)
	if err != nil {
		return nil, err
	}
	return verifyImageBundlePinnedParsed(sb, alg, sum, canonicalDigest, keys)
}

func verifyImageBundlePinnedParsed(sb *sigstoreBundleJSON, alg string, sum []byte, canonicalDigest string, keys []PinnedKey) (*VerifiedKey, error) {
	dssePayload, paeBytes, dsseSig, err := extractDSSEEnvelope(sb)
	if err != nil {
		return nil, err
	}
	if sb.VerificationMaterial == nil {
		return nil, errors.New("provenance: bundle missing verificationMaterial")
	}
	if sb.VerificationMaterial.PublicKey != nil && (sb.VerificationMaterial.Certificate != nil || sb.VerificationMaterial.X509CertificateChain != nil) {
		return nil, errors.New("provenance: bundle verificationMaterial sets both publicKey and certificate material")
	}
	if sb.VerificationMaterial.Certificate != nil || sb.VerificationMaterial.X509CertificateChain != nil {
		return nil, fmt.Errorf("%w: bundle carries a certificate, verified against a trusted root", ErrSignatureKind)
	}
	if sb.VerificationMaterial.PublicKey == nil {
		return nil, errors.New("provenance: key-signed bundle missing verificationMaterial.publicKey")
	}
	pinned, err := pinnedPKIXKeys(keys)
	if err != nil {
		return nil, err
	}
	var matched *PinnedKey
	for i := range pinned {
		if verifyPublicKeySignature(pinned[i].pkix, paeBytes, dsseSig, 0, false) == nil {
			matched = &pinned[i]
			break
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("%w: bundle DSSE signature verifies against no pinned PKIX key", ErrUnpinnedKey)
	}
	// Digest binding is checked AFTER signature verification over carried PAE
	// bytes (REQ-image-digest-binding, REQ-image-pinned-key).
	if err := verifyStatementDigestAndPredicate(dssePayload, alg, sum); err != nil {
		return nil, err
	}
	return &VerifiedKey{
		Kind:        PKIX,
		Fingerprint: matched.fingerprint,
		Digest:      canonicalDigest,
	}, nil
}

func verifyImageEnvelopePinned(e SimpleSigningEnvelope, alg string, sum []byte, canonicalDigest string, keys []PinnedKey) (*VerifiedKey, error) {
	if e.Certificate != "" {
		return nil, fmt.Errorf("%w: simple-signing envelope carries a certificate, verified against a trusted root", ErrSignatureKind)
	}
	if len(e.Payload) == 0 || e.Signature == "" || e.Chain != "" {
		return nil, errors.New("provenance: key-signed simple-signing envelope requires payload and signature with no certificate or chain")
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil {
		return nil, fmt.Errorf("provenance: simple-signing envelope signature: %w", err)
	}
	if len(sig) == 0 {
		return nil, errors.New("provenance: simple-signing envelope signature is empty")
	}
	pinned, err := pinnedPKIXKeys(keys)
	if err != nil {
		return nil, err
	}
	var matched *PinnedKey
	for i := range pinned {
		if verifyPublicKeySignature(pinned[i].pkix, e.Payload, sig, 0, false) == nil {
			matched = &pinned[i]
			break
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("%w: simple-signing envelope verifies against no pinned PKIX key", ErrUnpinnedKey)
	}
	if err := verifySimpleSigningPayloadDigest(e.Payload, alg, sum); err != nil {
		return nil, fmt.Errorf("provenance: simple-signing envelope: %w", err)
	}
	return &VerifiedKey{
		Kind:        PKIX,
		Fingerprint: matched.fingerprint,
		Digest:      canonicalDigest,
	}, nil
}

func verifyOpenPGP(payload, sig []byte, keys []PinnedKey) (*VerifiedKey, error) {
	var ring openpgp.EntityList
	var pinned []PinnedKey
	for _, k := range keys {
		if k.kind == OpenPGP && k.pgp != nil {
			ring = append(ring, k.pgp)
			pinned = append(pinned, k)
		}
	}
	if len(pinned) == 0 {
		return nil, fmt.Errorf("%w: no pinned key of the signature's kind (openpgp)", ErrUnpinnedKey)
	}
	body, err := armorBody(sig)
	if err != nil {
		return nil, fmt.Errorf("provenance: OpenPGP signature armor: %w", err)
	}
	ps, err := readPackets(body, false)
	if err != nil {
		return nil, fmt.Errorf("provenance: OpenPGP signature packet: %w", err)
	}
	if len(ps) != 1 {
		return nil, fmt.Errorf("provenance: OpenPGP signature body holds %d packets, not one", len(ps))
	}
	pgpSig, ok := ps[0].(*packet.Signature)
	if !ok {
		return nil, fmt.Errorf("provenance: OpenPGP signature body holds a %T, not a signature packet", ps[0])
	}
	if pgpSig.SigType != packet.SigTypeBinary {
		return nil, fmt.Errorf("provenance: OpenPGP signature of type %#x, not a binary-mode one", int(pgpSig.SigType))
	}
	if (&packet.Config{}).RejectMessageHashAlgorithm(pgpSig.Hash) {
		return nil, fmt.Errorf("provenance: OpenPGP signature under hash %v, which is refused", pgpSig.Hash)
	}
	if pgpSig.IssuerKeyId == nil {
		return nil, errors.New("provenance: OpenPGP signature names no issuer")
	}
	candidates := ring.KeysByIdUsage(*pgpSig.IssuerKeyId, packet.KeyFlagSign)
	if len(candidates) == 0 {
		if len(ring.KeysById(*pgpSig.IssuerKeyId)) != 0 {
			return nil, fmt.Errorf("%w: OpenPGP signature by the pinned key %016X, whose key flags do not admit signing", ErrUnpinnedKey, *pgpSig.IssuerKeyId)
		}
		return nil, fmt.Errorf("%w: OpenPGP signature by an unpinned key %016X", ErrUnpinnedKey, *pgpSig.IssuerKeyId)
	}
	if err := noCriticalNotation(pgpSig); err != nil {
		return nil, fmt.Errorf("provenance: OpenPGP signature does not verify against the pinned keys: %w", err)
	}
	var validityErr error
	for i := range candidates {
		h, err := pgpSig.PrepareVerify()
		if err != nil {
			return nil, fmt.Errorf("provenance: OpenPGP signature: %w", err)
		}
		h.Write(payload)
		if candidates[i].PublicKey.VerifySignature(h, pgpSig) != nil {
			continue
		}
		if err := openPGPValidAt(&candidates[i], pgpSig.CreationTime); err != nil {
			if validityErr == nil {
				validityErr = err
			}
			continue
		}
		fp := openPGPFingerprint(candidates[i].Entity.PrimaryKey)
		for j := range pinned {
			if pinned[j].fingerprint == fp {
				return &VerifiedKey{Kind: OpenPGP, Fingerprint: pinned[j].fingerprint}, nil
			}
		}
		return nil, fmt.Errorf("%w: OpenPGP signature by an unpinned key %s", ErrUnpinnedKey, fp)
	}
	if validityErr != nil {
		return nil, fmt.Errorf("%w: OpenPGP signature by a pinned key not fit to sign at its time: %v", ErrUnpinnedKey, validityErr)
	}
	return nil, errors.New("provenance: OpenPGP signature does not verify against the pinned keys")
}

func openPGPValidAt(key *openpgp.Key, at time.Time) error {
	e := key.Entity
	primarySig, primaryID := e.PrimarySelfSignature()
	if primarySig == nil {
		return errors.New("the key carries no self-signature")
	}
	if key.SelfSignature == nil {
		return errors.New("the key carries no binding signature")
	}
	for _, s := range []*packet.Signature{primarySig, key.SelfSignature, key.SelfSignature.EmbeddedSignature} {
		if err := noCriticalNotation(s); err != nil {
			return err
		}
	}
	if e.PrimaryKey.CreationTime.After(at) {
		return errors.New("the key was not yet created at the signature's time")
	}
	if e.PrimaryKey.KeyExpired(primarySig, at) {
		return errors.New("the key was expired at the signature's time")
	}
	if sigLapsedAt(primarySig, at) {
		return errors.New("the key's self-signature had lapsed at the signature's time")
	}
	if key.PublicKey.IsSubkey {
		if key.PublicKey.CreationTime.After(at) {
			return errors.New("the signing subkey was not yet created at the signature's time")
		}
		if key.PublicKey.KeyExpired(key.SelfSignature, at) {
			return errors.New("the signing subkey was expired at the signature's time")
		}
		if sigLapsedAt(key.SelfSignature, at) {
			return errors.New("the signing subkey's binding had lapsed at the signature's time")
		}
		if sigLapsedAt(key.SelfSignature.EmbeddedSignature, at) {
			return errors.New("the signing subkey's back-signature had lapsed at the signature's time")
		}
	}
	if openPGPRevokedAt(e.Revocations, at) {
		return errors.New("the key was revoked at the signature's time")
	}
	if key.PublicKey.IsSubkey && openPGPRevokedAt(key.Revocations, at) {
		return errors.New("the signing subkey was revoked at the signature's time")
	}
	if primaryID != nil && openPGPRevokedAt(primaryID.Revocations, at) {
		return errors.New("the key's identity was revoked at the signature's time")
	}
	return nil
}

func noCriticalNotation(sig *packet.Signature) error {
	if sig == nil {
		return nil
	}
	for _, n := range sig.Notations {
		if n.IsCritical {
			return fmt.Errorf("a signature carries the critical notation %q, which this verifier does not know", n.Name)
		}
	}
	return nil
}

func sigLapsedAt(sig *packet.Signature, at time.Time) bool {
	if sig == nil || sig.SigLifetimeSecs == nil || *sig.SigLifetimeSecs == 0 {
		return false
	}
	return sig.CreationTime.Add(time.Duration(*sig.SigLifetimeSecs) * time.Second).Before(at)
}

func openPGPRevokedAt(revocations []*packet.Signature, at time.Time) bool {
	for _, r := range revocations {
		if r.RevocationReason == nil {
			return true
		}
		switch *r.RevocationReason {
		case packet.KeySuperseded, packet.KeyRetired, packet.UserIDNotValid:
			if !r.CreationTime.After(at) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

type sshEnvelope struct {
	Preamble  [6]byte
	Version   uint32
	PublicKey string
	Namespace string
	Reserved  string
	HashAlg   string
	Signature string
}

type sshSignedBlob struct {
	Namespace string
	Reserved  string
	HashAlg   string
	Hash      string
}

const (
	sshPreamble  = "SSHSIG"
	sshVersion   = 1
	sshNamespace = "git"
)

func newSSHHash(alg string) (hash.Hash, bool) {
	switch alg {
	case "sha256":
		return sha256.New(), true
	case "sha512":
		return sha512.New(), true
	default:
		return nil, false
	}
}

func verifySSH(payload, sig []byte, keys []PinnedKey) (*VerifiedKey, error) {
	var pinned []PinnedKey
	for _, k := range keys {
		if k.kind == SSH && k.ssh != nil {
			pinned = append(pinned, k)
		}
	}
	if len(pinned) == 0 {
		return nil, fmt.Errorf("%w: no pinned key of the signature's kind (ssh)", ErrUnpinnedKey)
	}
	blk, _ := pem.Decode(sig)
	if blk == nil {
		return nil, errors.New("provenance: the SSH signature's body does not decode as a PEM block")
	}
	if len(blk.Headers) != 0 {
		return nil, errors.New("provenance: the SSH signature's armor carries header lines")
	}
	var env sshEnvelope
	if err := ssh.Unmarshal(blk.Bytes, &env); err != nil {
		return nil, fmt.Errorf("provenance: SSH signature envelope: %w", err)
	}
	if string(env.Preamble[:]) != sshPreamble {
		return nil, fmt.Errorf("provenance: SSH signature envelope: preamble %q", env.Preamble[:])
	}
	if env.Version != sshVersion {
		return nil, fmt.Errorf("provenance: SSH signature envelope: version %d", env.Version)
	}
	if env.Namespace != sshNamespace {
		return nil, fmt.Errorf("provenance: SSH signature made in namespace %q, not git's", env.Namespace)
	}
	h, ok := newSSHHash(env.HashAlg)
	if !ok {
		return nil, fmt.Errorf("provenance: SSH signature envelope: hash algorithm %q", env.HashAlg)
	}
	embedded, err := ssh.ParsePublicKey([]byte(env.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("provenance: SSH signature's key: %w", err)
	}
	fp := ssh.FingerprintSHA256(embedded)
	var key *PinnedKey
	for i := range pinned {
		if pinned[i].fingerprint == fp {
			key = &pinned[i]
			break
		}
	}
	if key == nil {
		return nil, fmt.Errorf("%w: SSH signature by an unpinned key %s", ErrUnpinnedKey, fp)
	}
	var sshSig ssh.Signature
	if err := ssh.Unmarshal([]byte(env.Signature), &sshSig); err != nil {
		return nil, fmt.Errorf("provenance: SSH signature: %w", err)
	}
	if sshSig.Format == ssh.KeyAlgoRSA {
		return nil, errors.New("provenance: SSH signature in the ssh-rsa (SHA-1) form is refused")
	}
	if len(sshSig.Rest) != 0 && !sshFIDOKey(key.ssh.Type()) {
		return nil, errors.New("provenance: SSH signature carries bytes after its blob")
	}
	h.Write(payload)
	blob := append([]byte(sshPreamble), ssh.Marshal(sshSignedBlob{
		Namespace: env.Namespace,
		Reserved:  "",
		HashAlg:   env.HashAlg,
		Hash:      string(h.Sum(nil)),
	})...)
	if err := key.ssh.Verify(blob, &sshSig); err != nil {
		return nil, fmt.Errorf("provenance: SSH signature does not verify against the pinned key %s: %w", fp, err)
	}
	return &VerifiedKey{Kind: SSH, Fingerprint: key.fingerprint}, nil
}

func sshFIDOKey(keyType string) bool {
	return keyType == ssh.KeyAlgoSKED25519 || keyType == ssh.KeyAlgoSKECDSA256
}
