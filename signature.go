package provenance

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
)

// SignatureKind names a cryptographic signature or pinned-key kind:
// Sigstore, OpenPGP, or SSH for git objects (REQ-verify-signature-kind),
// and PKIX for pinned-key OCI image carriers (REQ-image-pinned-key).
type SignatureKind string

const (
	// Sigstore is gitsign's CMS signature, verified by Verify against a
	// trusted root.
	Sigstore SignatureKind = "sigstore"
	// OpenPGP is an OpenPGP signature, verified against pinned keys.
	OpenPGP SignatureKind = "openpgp"
	// SSH is an SSH signature, verified against pinned keys.
	SSH SignatureKind = "ssh"
	// PKIX is a SubjectPublicKeyInfo public key ("PUBLIC KEY"), used to
	// verify key-signed OCI image carriers via VerifyImagePinned.
	PKIX SignatureKind = "pkix"
)

// ErrSignatureKind marks a signature or carrier of a kind other than
// the one the verification takes: the artifact is signed, and in a
// recognized shape, but this verifier does not read that kind.
const ErrSignatureKind Error = "provenance: the signature is not of the kind this verification takes"

const (
	armorBegin = "-----BEGIN "
	armorEnd   = "-----END "
	armorClose = "-----"

	sigstoreLabel = "SIGNED MESSAGE"
	openPGPLabel  = "PGP SIGNATURE"
	sshLabel      = "SSH SIGNATURE"
	pkixKeyLabel  = "PUBLIC KEY"
)

func signatureKindForLabel(label string) (SignatureKind, bool) {
	switch label {
	case sigstoreLabel:
		return Sigstore, true
	case openPGPLabel:
		return OpenPGP, true
	case sshLabel:
		return SSH, true
	default:
		return "", false
	}
}

// SignatureKindOf reports the kind of the object's signature at its
// form's location (REQ-verify-signature-kind), establishing no trust:
// it reads the armor frame alone, never the body — whether the body
// decodes as the kind states is the verifier's check. An unsigned or
// malformed object, a signature that is not exactly one armored block,
// and a label naming no kind each fail closed.
func SignatureKindOf(obj Object) (SignatureKind, error) {
	if err := obj.validate(); err != nil {
		return "", err
	}
	_, sig, err := splitSignature(obj)
	if err != nil {
		return "", err
	}
	return signatureFrame(sig)
}

func signatureFrame(sig []byte) (SignatureKind, error) {
	label, err := armorLabel(sig, "the signature")
	if err != nil {
		return "", err
	}
	kind, ok := signatureKindForLabel(label)
	if !ok {
		return "", fmt.Errorf("provenance: signature label %q names no signature kind", label)
	}
	if err := oneArmoredBlock(sig, label, "the signature"); err != nil {
		return "", err
	}
	return kind, nil
}

func armorLabel(text []byte, what string) (string, error) {
	if !bytes.HasPrefix(text, []byte(armorBegin)) {
		return "", fmt.Errorf("provenance: %s does not begin with an armor header line", what)
	}
	line, _, _ := bytes.Cut(text, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	label, ok := bytes.CutSuffix(line[len(armorBegin):], []byte(armorClose))
	if !ok {
		return "", fmt.Errorf("provenance: %s's armor header line is malformed", what)
	}
	return string(label), nil
}

func oneArmoredBlock(text []byte, label, what string) error {
	if bytes.Count(text, []byte("\n"+armorBegin)) != 0 {
		return fmt.Errorf("provenance: %s holds more than one armor header line", what)
	}
	footer := []byte(armorEnd + label + armorClose)
	i := bytes.LastIndex(text, footer)
	if i <= 0 || text[i-1] != '\n' {
		return fmt.Errorf("provenance: %s has no armor footer line matching its header", what)
	}
	if len(bytes.Trim(text[i+len(footer):], asciiSpace)) != 0 {
		return fmt.Errorf("provenance: %s carries bytes beside its armored block", what)
	}
	if bytes.Count(text, []byte("\n"+armorEnd)) != 1 {
		return fmt.Errorf("provenance: %s holds more than one armor footer line", what)
	}
	return nil
}

const asciiSpace = " \t\r\n\v\f"

func sigstoreSignature(sig []byte) ([]byte, error) {
	kind, err := signatureFrame(sig)
	if err != nil {
		return nil, err
	}
	if kind != Sigstore {
		return nil, fmt.Errorf("%w: a %s signature, not a sigstore one", ErrSignatureKind, kind)
	}
	blk, _ := pem.Decode(sig)
	if blk == nil {
		return nil, errors.New("provenance: the sigstore signature's body does not decode as a PEM block")
	}
	if len(blk.Headers) != 0 {
		return nil, errors.New("provenance: the sigstore signature's armor carries header lines")
	}
	return blk.Bytes, nil
}
