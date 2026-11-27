package provenance

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/note"
)

type logCheckpoint struct {
	Origin string
	Size   uint64
	Hash   []byte
}

func parseLogCheckpoint(data []byte) (logCheckpoint, error) {
	lines := bytes.SplitN(data, []byte("\n"), 4)
	if len(lines) < 4 {
		return logCheckpoint{}, errors.New("invalid checkpoint: too few lines")
	}
	origin := string(lines[0])
	if origin == "" {
		return logCheckpoint{}, errors.New("invalid checkpoint: empty origin")
	}
	size, err := strconv.ParseUint(string(lines[1]), 10, 64)
	if err != nil {
		return logCheckpoint{}, fmt.Errorf("invalid checkpoint size: %w", err)
	}
	h, err := base64.StdEncoding.DecodeString(string(lines[2]))
	if err != nil || len(h) == 0 {
		return logCheckpoint{}, errors.New("invalid checkpoint root hash")
	}
	return logCheckpoint{
		Origin: origin,
		Size:   size,
		Hash:   h,
	}, nil
}

// judgeCheckpoint verifies the checkpoint an inclusion proof carries
// against the pinned log the entry names: a signed note in the log's
// name — a Rekor v1 origin is that name and a tree identifier, a
// Rekor v2 origin the name alone, which must be the host of the
// pinned log's base URL — signed by the log's key under either
// generation's key-hint convention, other signers passed over, its
// root hash the proof's root and its size the proof's tree size
// (REQ-verify-embedded-rekor, REQ-image-offline-verification).
func judgeCheckpoint(envelope string, rootHash []byte, treeSize int64, pinned *transparencyLog) error {
	if envelope == "" {
		return errors.New("provenance: checkpoint: the entry carries none")
	}
	if pinned == nil || pinned.PublicKey == nil {
		return errors.New("provenance: checkpoint: pinned log has no public key")
	}
	origin, _, ok := strings.Cut(envelope, "\n")
	if !ok || origin == "" {
		return errors.New("provenance: checkpoint: malformed note")
	}
	name, treeID, generationOne := strings.Cut(origin, " - ")
	if generationOne {
		if _, err := strconv.ParseUint(treeID, 10, 64); err != nil {
			return fmt.Errorf("provenance: checkpoint: origin %q is neither a Rekor v1 nor a Rekor v2 origin", origin)
		}
	} else {
		u, err := url.Parse(pinned.BaseURL)
		if err != nil || u.Hostname() == "" || u.Hostname() != origin {
			return fmt.Errorf("provenance: checkpoint: origin %q is not the host of the pinned log's base URL", origin)
		}
	}
	if _, isEd := pinned.PublicKey.(ed25519.PublicKey); !isEd && pinned.SignatureHashFunc == 0 {
		return errors.New("provenance: checkpoint: the root states no signature hash for the log")
	}

	verifySig := func(msg, sig []byte) bool {
		return verifyPublicKeySignature(pinned.PublicKey, msg, sig, pinned.SignatureHashFunc, pinned.RSAPSS) == nil
	}
	v1Hint := rekorV1Hint(pinned.PublicKey)
	verifiers := []note.Verifier{noteKeyVerifier{name: name, hint: v1Hint, verify: verifySig}}
	if v2Hint, ok := c2spKeyHint(name, pinned.PublicKey); ok && v2Hint != v1Hint {
		verifiers = append(verifiers, noteKeyVerifier{name: name, hint: v2Hint, verify: verifySig})
	}
	n, err := note.Open([]byte(envelope), note.VerifierList(verifiers...))
	if err != nil {
		var unverified *note.UnverifiedNoteError
		var invalid *note.InvalidSignatureError
		if errors.As(err, &unverified) || errors.As(err, &invalid) {
			return errors.New("provenance: checkpoint: not signed by the pinned log key")
		}
		return fmt.Errorf("provenance: checkpoint: %w", err)
	}
	cp, err := parseLogCheckpoint([]byte(n.Text))
	if err != nil {
		return fmt.Errorf("provenance: checkpoint: %w", err)
	}
	if !bytes.Equal(cp.Hash, rootHash) {
		return errors.New("provenance: checkpoint: names a root the inclusion proof does not reach")
	}
	if treeSize < 0 || cp.Size != uint64(treeSize) {
		return fmt.Errorf("provenance: checkpoint: names a tree of %d, the inclusion proof %d", cp.Size, treeSize)
	}
	return nil
}

type noteKeyVerifier struct {
	name   string
	hint   uint32
	verify func(msg, sig []byte) bool
}

func (v noteKeyVerifier) Name() string                { return v.name }
func (v noteKeyVerifier) KeyHash() uint32             { return v.hint }
func (v noteKeyVerifier) Verify(msg, sig []byte) bool { return v.verify(msg, sig) }

// rekorV1Hint computes Rekor v1's 4-byte big-endian key hint: SHA-256(SPKI)[:4].
func rekorV1Hint(pub crypto.PublicKey) uint32 {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return 0
	}
	sum := sha256.Sum256(spki)
	return binary.BigEndian.Uint32(sum[:4])
}

// c2spKeyHint computes Rekor v2 / Tessera's C2SP signed-note 4-byte key hint.
func c2spKeyHint(origin string, pub crypto.PublicKey) (uint32, bool) {
	if origin == "" || !utf8.ValidString(origin) || strings.IndexFunc(origin, unicode.IsSpace) >= 0 || strings.Contains(origin, "+") {
		return 0, false
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return rekorV1Hint(k), true
	case ed25519.PublicKey:
		h := sha256.New()
		h.Write([]byte(origin))
		h.Write([]byte("\n"))
		h.Write([]byte{0x01})
		h.Write(k)
		sum := h.Sum(nil)
		return binary.BigEndian.Uint32(sum[:4]), true
	case *rsa.PublicKey:
		spki, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return 0, false
		}
		h := sha256.New()
		h.Write([]byte(origin))
		h.Write([]byte("\n"))
		h.Write([]byte{0xff})
		h.Write([]byte("PKIX-RSA-PKCS#1v1.5"))
		h.Write(spki)
		sum := h.Sum(nil)
		return binary.BigEndian.Uint32(sum[:4]), true
	default:
		return 0, false
	}
}

// RFC 6962 §2.1 Merkle tree hashing and inclusion proof verification.
func merkleLeafHash(canonicalBody []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(canonicalBody)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func merkleNodeHash(left, right []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left)
	h.Write(right)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func verifyMerkleInclusion(logIndex, treeSize int64, leafHash [32]byte, proof [][]byte, expectedRoot []byte) error {
	if logIndex < 0 || treeSize <= 0 || logIndex >= treeSize {
		return fmt.Errorf("merkle proof index %d out of bounds for tree size %d", logIndex, treeSize)
	}
	if len(expectedRoot) != sha256.Size {
		return fmt.Errorf("merkle root hash length %d, want %d", len(expectedRoot), sha256.Size)
	}
	idx := uint64(logIndex)
	size := uint64(treeSize)
	inner := bits.Len64(idx ^ (size - 1))
	border := bits.OnesCount64(idx >> uint(inner))
	if len(proof) != inner+border {
		return fmt.Errorf("merkle proof length %d, want %d", len(proof), inner+border)
	}
	cur := leafHash
	for i := range inner {
		if len(proof[i]) != sha256.Size {
			return fmt.Errorf("merkle proof hash %d length %d, want %d", i, len(proof[i]), sha256.Size)
		}
		if (idx>>uint(i))&1 == 0 {
			cur = merkleNodeHash(cur[:], proof[i])
		} else {
			cur = merkleNodeHash(proof[i], cur[:])
		}
	}
	for i := inner; i < len(proof); i++ {
		if len(proof[i]) != sha256.Size {
			return fmt.Errorf("merkle proof hash %d length %d, want %d", i, len(proof[i]), sha256.Size)
		}
		cur = merkleNodeHash(proof[i], cur[:])
	}
	if !bytes.Equal(cur[:], expectedRoot) {
		return errors.New("merkle inclusion proof does not reach expected root hash")
	}
	return nil
}
