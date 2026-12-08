package provenance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/greatliontech/provenance/internal/jcs"
)

const maxMerkleProofHashes = 64

func canonicalizeJSON(raw []byte) ([]byte, error) {
	return jcs.Canonicalize(raw)
}

// oidRekorTransparencyLogEntry returns the CMS unsigned attribute OID carrying
// a serialized Rekor TransparencyLogEntry protobuf message.
func oidRekorTransparencyLogEntry() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 3, 1}
}

type rekorInclusionProof struct {
	LogIndex   int64
	RootHash   []byte
	TreeSize   int64
	Hashes     [][]byte
	Checkpoint string
}

type rekorLogEntry struct {
	LogIndex             int64
	LogID                []byte
	Kind                 string
	Version              string
	IntegratedTime       int64
	SignedEntryTimestamp []byte
	InclusionProof       *rekorInclusionProof
	CanonicalizedBody    []byte
}

// Protobuf wire codec for dev.sigstore.rekor.v1.TransparencyLogEntry.
func decodeProtoBytes(b []byte, fn func(field uint64, wire uint64, val []byte, num uint64) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return errors.New("invalid protobuf varint tag")
		}
		b = b[n:]
		field := tag >> 3
		wire := tag & 0x07
		if field == 0 || field > 536870911 {
			return fmt.Errorf("invalid protobuf field number %d", field)
		}
		switch wire {
		case 0: // varint
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return errors.New("invalid protobuf varint value")
			}
			b = b[m:]
			if err := fn(field, wire, nil, v); err != nil {
				return err
			}
		case 1: // 64-bit
			if len(b) < 8 {
				return errors.New("truncated 64-bit protobuf field")
			}
			val := b[:8]
			b = b[8:]
			if err := fn(field, wire, val, 0); err != nil {
				return err
			}
		case 2: // length-delimited
			l, m := binary.Uvarint(b)
			if m <= 0 || l > uint64(len(b)-m) {
				return errors.New("truncated length-delimited protobuf field")
			}
			val := b[m : m+int(l)]
			b = b[m+int(l):]
			if err := fn(field, wire, val, 0); err != nil {
				return err
			}
		case 5: // 32-bit
			if len(b) < 4 {
				return errors.New("truncated 32-bit protobuf field")
			}
			val := b[:4]
			b = b[4:]
			if err := fn(field, wire, val, 0); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported protobuf wire type %d", wire)
		}
	}
	return nil
}

func decodeTransparencyLogEntryProto(raw []byte) (*rekorLogEntry, error) {
	out := &rekorLogEntry{}
	err := decodeProtoBytes(raw, func(field, wire uint64, val []byte, num uint64) error {
		switch {
		case field == 1 && wire == 0:
			out.LogIndex = int64(num)
		case field == 2 && wire == 2:
			return decodeProtoBytes(val, func(f, w uint64, v []byte, _ uint64) error {
				if f == 1 {
					if w != 2 {
						return fmt.Errorf("logId field %d wire mismatch %d", f, w)
					}
					out.LogID = append([]byte(nil), v...)
				}
				return nil
			})
		case field == 3 && wire == 2:
			return decodeProtoBytes(val, func(f, w uint64, v []byte, _ uint64) error {
				switch f {
				case 1:
					if w != 2 {
						return fmt.Errorf("kindVersion field %d wire mismatch %d", f, w)
					}
					out.Kind = string(v)
				case 2:
					if w != 2 {
						return fmt.Errorf("kindVersion field %d wire mismatch %d", f, w)
					}
					out.Version = string(v)
				}
				return nil
			})
		case field == 4 && wire == 0:
			out.IntegratedTime = int64(num)
		case field == 5 && wire == 2:
			return decodeProtoBytes(val, func(f, w uint64, v []byte, _ uint64) error {
				if f == 1 {
					if w != 2 {
						return fmt.Errorf("inclusionPromise field %d wire mismatch %d", f, w)
					}
					out.SignedEntryTimestamp = append([]byte(nil), v...)
				}
				return nil
			})
		case field == 6 && wire == 2:
			proof := out.InclusionProof
			if proof == nil {
				proof = &rekorInclusionProof{}
			}
			if err := decodeProtoBytes(val, func(f, w uint64, v []byte, u uint64) error {
				switch f {
				case 1:
					if w != 0 {
						return fmt.Errorf("inclusionProof field %d wire mismatch %d", f, w)
					}
					proof.LogIndex = int64(u)
				case 2:
					if w != 2 {
						return fmt.Errorf("inclusionProof field %d wire mismatch %d", f, w)
					}
					proof.RootHash = append([]byte(nil), v...)
				case 3:
					if w != 0 {
						return fmt.Errorf("inclusionProof field %d wire mismatch %d", f, w)
					}
					proof.TreeSize = int64(u)
				case 4:
					if w != 2 {
						return fmt.Errorf("inclusionProof field %d wire mismatch %d", f, w)
					}
					if len(proof.Hashes) >= maxMerkleProofHashes {
						return errors.New("inclusion proof has too many hashes")
					}
					proof.Hashes = append(proof.Hashes, append([]byte(nil), v...))
				case 5:
					if w != 2 {
						return fmt.Errorf("inclusionProof field %d wire mismatch %d", f, w)
					}
					return decodeProtoBytes(v, func(cf, cw uint64, cv []byte, _ uint64) error {
						if cf == 1 {
							if cw != 2 {
								return fmt.Errorf("checkpoint field %d wire mismatch %d", cf, cw)
							}
							proof.Checkpoint = string(cv)
						}
						return nil
					})
				}
				return nil
			}); err != nil {
				return err
			}
			out.InclusionProof = proof
		case field == 7 && wire == 2:
			out.CanonicalizedBody = append([]byte(nil), val...)
		default:
			if (field == 1 || field == 4) && wire != 0 {
				return fmt.Errorf("field %d wire mismatch %d", field, wire)
			}
			if (field == 2 || field == 3 || field == 5 || field == 6 || field == 7) && wire != 2 {
				return fmt.Errorf("field %d wire mismatch %d", field, wire)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func appendProtoVarintField(dst []byte, field uint64, v uint64) []byte {
	if v == 0 {
		return dst
	}
	dst = binary.AppendUvarint(dst, (field<<3)|0)
	return binary.AppendUvarint(dst, v)
}

func appendProtoBytesField(dst []byte, field uint64, b []byte) []byte {
	if len(b) == 0 {
		return dst
	}
	dst = binary.AppendUvarint(dst, (field<<3)|2)
	dst = binary.AppendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func encodeTransparencyLogEntryProto(e *rekorLogEntry) []byte {
	if e == nil {
		return nil
	}
	var out []byte
	out = appendProtoVarintField(out, 1, uint64(e.LogIndex))
	if len(e.LogID) > 0 {
		logIDMsg := appendProtoBytesField(nil, 1, e.LogID)
		out = appendProtoBytesField(out, 2, logIDMsg)
	}
	if e.Kind != "" || e.Version != "" {
		var kvMsg []byte
		kvMsg = appendProtoBytesField(kvMsg, 1, []byte(e.Kind))
		kvMsg = appendProtoBytesField(kvMsg, 2, []byte(e.Version))
		out = appendProtoBytesField(out, 3, kvMsg)
	}
	out = appendProtoVarintField(out, 4, uint64(e.IntegratedTime))
	if len(e.SignedEntryTimestamp) > 0 {
		promMsg := appendProtoBytesField(nil, 1, e.SignedEntryTimestamp)
		out = appendProtoBytesField(out, 5, promMsg)
	}
	if e.InclusionProof != nil {
		var pMsg []byte
		pMsg = appendProtoVarintField(pMsg, 1, uint64(e.InclusionProof.LogIndex))
		pMsg = appendProtoBytesField(pMsg, 2, e.InclusionProof.RootHash)
		pMsg = appendProtoVarintField(pMsg, 3, uint64(e.InclusionProof.TreeSize))
		for _, h := range e.InclusionProof.Hashes {
			pMsg = appendProtoBytesField(pMsg, 4, h)
		}
		if e.InclusionProof.Checkpoint != "" {
			cpMsg := appendProtoBytesField(nil, 1, []byte(e.InclusionProof.Checkpoint))
			pMsg = appendProtoBytesField(pMsg, 5, cpMsg)
		}
		out = appendProtoBytesField(out, 6, pMsg)
	}
	out = appendProtoBytesField(out, 7, e.CanonicalizedBody)
	return out
}

func entryFromAttrs(attrs []cmsAttribute) (*rekorLogEntry, error) {
	var raw []byte
	if err := unmarshalAttribute(attrs, oidRekorTransparencyLogEntry(), &raw); err != nil {
		return nil, fmt.Errorf("error unmarshalling attribute: %w", err)
	}
	entry, err := decodeTransparencyLogEntryProto(raw)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling TransparencyLogEntry attribute: %w", err)
	}
	return entry, nil
}

// hashedRekordSigHash returns the signature hash required to match
// hashedrekord/0.0.1's "sha256" body algorithm (0 for Ed25519,
// crypto.SHA256 for RSA and ECDSA including P-384 and P-521).
func hashedRekordSigHash(pub crypto.PublicKey) crypto.Hash {
	if _, ok := pub.(ed25519.PublicKey); ok {
		return 0
	}
	return crypto.SHA256
}

// HashedRekordBody computes the canonical RFC 8785 Rekor HashedRekord v0.0.1
// entry body for (message, sig, cert), verifying that sig is a valid signature
// over message under cert before canonicalizing.
func HashedRekordBody(ctx context.Context, message, sig []byte, cert *x509.Certificate) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if cert == nil || len(cert.Raw) == 0 {
		return nil, errors.New("error marshalling cert: nil certificate")
	}
	if err := verifyPublicKeySignature(cert.PublicKey, message, sig, hashedRekordSigHash(cert.PublicKey), false); err != nil {
		return nil, fmt.Errorf("error canonicalizing entry: %w", err)
	}
	return hashedRekordBodyUnchecked(message, sig, cert)
}

func hashedRekordBodyUnchecked(message, sig []byte, cert *x509.Certificate) ([]byte, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, errors.New("error marshalling cert: nil certificate")
	}
	sum := sha256.Sum256(message)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	doc := map[string]any{
		"apiVersion": "0.0.1",
		"kind":       "hashedrekord",
		"spec": map[string]any{
			"data": map[string]any{
				"hash": map[string]any{
					"algorithm": "sha256",
					"value":     hex.EncodeToString(sum[:]),
				},
			},
			"signature": map[string]any{
				"content": base64.StdEncoding.EncodeToString(sig),
				"publicKey": map[string]any{
					"content": base64.StdEncoding.EncodeToString(certPEM),
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("error canonicalizing entry: %w", err)
	}
	canonical, err := canonicalizeJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("error canonicalizing entry: %w", err)
	}
	return canonical, nil
}

type rekorSETPayload struct {
	Body           string `json:"body"`
	IntegratedTime int64  `json:"integratedTime"`
	LogIndex       int64  `json:"logIndex"`
	LogID          string `json:"logID"`
}

func verifyRekorSET(canonicalBody []byte, integratedTime, logIndex int64, logIDHex string, set []byte, tr *TrustedRoot) (*transparencyLog, time.Time, error) {
	if len(set) == 0 {
		return nil, time.Time{}, errors.New("missing signed entry timestamp")
	}
	if integratedTime <= 0 {
		return nil, time.Time{}, errors.New("invalid Rekor integratedTime")
	}
	if logIndex < 0 {
		return nil, time.Time{}, errors.New("negative Rekor logIndex")
	}
	log, ok := tr.rekorLogs[logIDHex]
	if !ok {
		return nil, time.Time{}, errors.New("provenance: the entry names a log the root does not")
	}
	if log.ValidityPeriodStart.IsZero() {
		return nil, time.Time{}, errors.New("Rekor log key has no validity period start")
	}
	at := time.Unix(integratedTime, 0)
	if at.Before(log.ValidityPeriodStart) || (!log.ValidityPeriodEnd.IsZero() && at.After(log.ValidityPeriodEnd)) {
		return nil, time.Time{}, fmt.Errorf("Rekor log key is not valid at integrated time %s", at.UTC().Format(time.RFC3339))
	}
	payload := rekorSETPayload{
		Body:           base64.StdEncoding.EncodeToString(canonicalBody),
		IntegratedTime: integratedTime,
		LogIndex:       logIndex,
		LogID:          logIDHex,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, time.Time{}, err
	}
	canonical, err := canonicalizeJSON(raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := verifyPublicKeySignature(log.PublicKey, canonical, set, log.SignatureHashFunc, log.RSAPSS); err != nil {
		return nil, time.Time{}, fmt.Errorf("signed entry timestamp: %w", err)
	}
	return log, at, nil
}

// verifyEmbeddedTLogEntryOffline verifies an embedded gitsign Rekor entry
// (whose CanonicalizedBody has already been bound to OUR signature's
// HashedRekordBody): SET verification against tr.rekorLogs, RFC 6962 Merkle
// inclusion proof verification, and checkpoint note verification.
func verifyEmbeddedTLogEntryOffline(e *rekorLogEntry, tr *TrustedRoot) error {
	if e == nil {
		return errors.New("nil Rekor entry")
	}
	if len(e.LogID) == 0 {
		return errors.New("Rekor entry missing log ID")
	}
	if e.InclusionProof == nil {
		return errors.New("Rekor entry missing inclusion proof")
	}
	logIDHex := hex.EncodeToString(e.LogID)
	log, _, err := verifyRekorSET(e.CanonicalizedBody, e.IntegratedTime, e.LogIndex, logIDHex, e.SignedEntryTimestamp, tr)
	if err != nil {
		return err
	}
	leafHash := merkleLeafHash(e.CanonicalizedBody)
	if err := verifyMerkleInclusion(e.InclusionProof.LogIndex, e.InclusionProof.TreeSize, leafHash, e.InclusionProof.Hashes, e.InclusionProof.RootHash); err != nil {
		return err
	}
	return judgeCheckpoint(e.InclusionProof.Checkpoint, e.InclusionProof.RootHash, e.InclusionProof.TreeSize, log)
}

// Bundle transparency-log entry JSON representation inside Sigstore Bundle v0.3.
type bundleTLogEntryJSON struct {
	LogIndex         jsonInt64              `json:"logIndex"`
	LogID            *logIDJSON             `json:"logId"`
	KindVersion      *bundleKindVersionJSON `json:"kindVersion"`
	IntegratedTime   jsonInt64              `json:"integratedTime"`
	InclusionPromise *bundlePromiseJSON     `json:"inclusionPromise"`
	InclusionProof   *bundleInclusionProof  `json:"inclusionProof"`
	CanonicalBody    string                 `json:"canonicalizedBody"`
}

type bundleKindVersionJSON struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

type bundlePromiseJSON struct {
	SignedEntryTimestamp string `json:"signedEntryTimestamp"`
}

type bundleInclusionProof struct {
	LogIndex   jsonInt64           `json:"logIndex"`
	RootHash   string              `json:"rootHash"`
	TreeSize   jsonInt64           `json:"treeSize"`
	Hashes     []string            `json:"hashes"`
	Checkpoint *bundleCheckpointJS `json:"checkpoint"`
}

type bundleCheckpointJS struct {
	Envelope string `json:"envelope"`
}

// jsonInt64 parses protobuf JSON int64 fields, which protojson serializes as
// decimal strings ("2940469140") or JSON numbers.
type jsonInt64 struct {
	Value int64
	Set   bool
}

func (j *jsonInt64) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if bytes.Equal(trimmed, []byte("null")) {
		*j = jsonInt64{}
		return nil
	}
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if s == "" {
			*j = jsonInt64{}
			return nil
		}
		if strings.HasPrefix(s, "+") {
			return fmt.Errorf("invalid int64 string %q: leading '+' forbidden", s)
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int64 string %q: %w", s, err)
		}
		j.Value = n
		j.Set = true
		return nil
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return err
	}
	j.Value = n
	j.Set = true
	return nil
}

func (b bundleTLogEntryJSON) toRekorLogEntry() (*rekorLogEntry, error) {
	if !b.LogIndex.Set || b.LogIndex.Value < 0 {
		return nil, errors.New("bundle tlog entry missing valid logIndex")
	}
	if b.LogID == nil || b.LogID.KeyID == "" {
		return nil, errors.New("bundle tlog entry missing logId.keyId")
	}
	logID, err := base64.StdEncoding.DecodeString(b.LogID.KeyID)
	if err != nil || len(logID) == 0 {
		return nil, errors.New("bundle tlog entry invalid logId.keyId")
	}
	if b.KindVersion == nil || b.KindVersion.Kind == "" || b.KindVersion.Version == "" {
		return nil, errors.New("bundle tlog entry missing kindVersion")
	}
	if b.CanonicalBody == "" {
		return nil, errors.New("bundle tlog entry missing canonicalizedBody")
	}
	body, err := base64.StdEncoding.DecodeString(b.CanonicalBody)
	if err != nil || len(body) == 0 {
		return nil, errors.New("bundle tlog entry invalid canonicalizedBody")
	}
	var set []byte
	if b.InclusionPromise != nil && b.InclusionPromise.SignedEntryTimestamp != "" {
		set, err = base64.StdEncoding.DecodeString(b.InclusionPromise.SignedEntryTimestamp)
		if err != nil {
			return nil, errors.New("bundle tlog entry invalid signedEntryTimestamp")
		}
	}
	var proof *rekorInclusionProof
	if b.InclusionProof != nil {
		if !b.InclusionProof.LogIndex.Set || !b.InclusionProof.TreeSize.Set {
			return nil, errors.New("bundle inclusion proof missing logIndex or treeSize")
		}
		rootHash, err := base64.StdEncoding.DecodeString(b.InclusionProof.RootHash)
		if err != nil || len(rootHash) == 0 {
			return nil, errors.New("bundle inclusion proof invalid rootHash")
		}
		if len(b.InclusionProof.Hashes) > maxMerkleProofHashes {
			return nil, errors.New("bundle inclusion proof has too many hashes")
		}
		hashes := make([][]byte, 0, len(b.InclusionProof.Hashes))
		for _, hs := range b.InclusionProof.Hashes {
			hb, err := base64.StdEncoding.DecodeString(hs)
			if err != nil {
				return nil, errors.New("bundle inclusion proof invalid hash")
			}
			hashes = append(hashes, hb)
		}
		var cp string
		if b.InclusionProof.Checkpoint != nil {
			cp = b.InclusionProof.Checkpoint.Envelope
		}
		proof = &rekorInclusionProof{
			LogIndex:   b.InclusionProof.LogIndex.Value,
			RootHash:   rootHash,
			TreeSize:   b.InclusionProof.TreeSize.Value,
			Hashes:     hashes,
			Checkpoint: cp,
		}
	}
	return &rekorLogEntry{
		LogIndex:             b.LogIndex.Value,
		LogID:                logID,
		Kind:                 b.KindVersion.Kind,
		Version:              b.KindVersion.Version,
		IntegratedTime:       b.IntegratedTime.Value,
		SignedEntryTimestamp: set,
		InclusionProof:       proof,
		CanonicalizedBody:    body,
	}, nil
}

// verifyBundleRekorV2Entry rebuilds the canonical Rekor v2 hashedrekord v0.0.2
// entry from the bundle's verified (paeBytes, dsseSig, leaf), checks that the
// bundle entry carries no v1 signed entry timestamp and matches the canonical
// body byte-for-byte, and returns its RFC 6962 Merkle leaf hash.
func verifyBundleRekorV2Entry(entry *rekorLogEntry, paeBytes, dsseSig []byte, leaf *x509.Certificate) ([32]byte, error) {
	if len(entry.SignedEntryTimestamp) > 0 {
		return [32]byte{}, errors.New("Rekor v2 entry must not carry a signed entry timestamp")
	}
	keyDetails, protoHashAlg, hashFunc, err := rekorV2KeyAlgorithmDetails(leaf.PublicKey)
	if err != nil {
		return [32]byte{}, err
	}
	digest, err := hashBytes(hashFunc, paeBytes)
	if err != nil {
		return [32]byte{}, err
	}
	doc := map[string]any{
		"apiVersion": "0.0.2",
		"kind":       "hashedrekord",
		"spec": map[string]any{
			"hashedRekordV002": map[string]any{
				"data": map[string]any{
					"algorithm": protoHashAlg,
					"digest":    base64.StdEncoding.EncodeToString(digest),
				},
				"signature": map[string]any{
					"content": base64.StdEncoding.EncodeToString(dsseSig),
					"verifier": map[string]any{
						"keyDetails": keyDetails,
						"x509Certificate": map[string]any{
							"rawBytes": base64.StdEncoding.EncodeToString(leaf.Raw),
						},
					},
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return [32]byte{}, err
	}
	canonical, err := canonicalizeJSON(raw)
	if err != nil {
		return [32]byte{}, err
	}
	if !bytes.Equal(entry.CanonicalizedBody, canonical) {
		return [32]byte{}, errors.New("Rekor v2 canonicalizedBody does not match bundle signature and leaf")
	}
	return merkleLeafHash(canonical), nil
}

// verifyBundleRekorV1Body binds a Rekor v1 entry's canonicalizedBody to the
// bundle's DSSE payload, signature, and leaf certificate.
func verifyBundleRekorV1Body(entry *rekorLogEntry, dssePayload, paeBytes, dsseSig []byte, leaf *x509.Certificate) error {
	var header struct {
		Kind       string          `json:"kind"`
		APIVersion string          `json:"apiVersion"`
		Spec       json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(entry.CanonicalizedBody, &header); err != nil {
		return fmt.Errorf("invalid Rekor v1 entry JSON: %w", err)
	}
	if header.Kind != entry.Kind || header.APIVersion != entry.Version {
		return fmt.Errorf("Rekor entry kind/version mismatch: %s/%s != %s/%s", header.Kind, header.APIVersion, entry.Kind, entry.Version)
	}

	switch {
	case header.Kind == "dsse" && header.APIVersion == "0.0.1":
		var spec struct {
			PayloadHash *struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"payloadHash"`
			EnvelopeHash *struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"envelopeHash"`
			Signatures []struct {
				Signature string `json:"signature"`
				Verifier  string `json:"verifier"`
			} `json:"signatures"`
		}
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return err
		}
		if len(spec.Signatures) != 1 || spec.PayloadHash == nil || spec.EnvelopeHash == nil {
			return errors.New("invalid dsse v0.0.1 entry spec")
		}
		if spec.PayloadHash.Algorithm != "sha256" || spec.EnvelopeHash.Algorithm != "sha256" {
			return errors.New("unsupported dsse v0.0.1 hash algorithm")
		}
		if envBytes, err := hex.DecodeString(spec.EnvelopeHash.Value); err != nil || len(envBytes) != sha256.Size {
			return errors.New("invalid dsse v0.0.1 envelopeHash")
		}
		gotPayloadHash, err := hex.DecodeString(spec.PayloadHash.Value)
		if err != nil {
			return errors.New("invalid dsse v0.0.1 payloadHash")
		}
		wantPayloadHash := sha256.Sum256(dssePayload)
		if !bytes.Equal(gotPayloadHash, wantPayloadHash[:]) {
			return errors.New("dsse v0.0.1 payloadHash does not match bundle payload")
		}
		entrySig, err := base64.StdEncoding.DecodeString(spec.Signatures[0].Signature)
		if err != nil || !bytes.Equal(entrySig, dsseSig) {
			return errors.New("dsse v0.0.1 signature does not match bundle signature")
		}
		verifierPEM, err := base64.StdEncoding.DecodeString(spec.Signatures[0].Verifier)
		if err != nil {
			// Rekor dsse v0.0.1 stores verifier as PEM text in JSON string (which is base64 in OpenAPI strfmt.Base64, or raw PEM).
			verifierPEM = []byte(spec.Signatures[0].Verifier)
		}
		if !bytes.HasPrefix(bytes.TrimSpace(verifierPEM), []byte("-----BEGIN ")) {
			verifierPEM = []byte(spec.Signatures[0].Verifier)
		}
		entryCert, err := parseOnePEMCert(string(verifierPEM))
		if err != nil || !bytes.Equal(entryCert.Raw, leaf.Raw) {
			return errors.New("dsse v0.0.1 verifier certificate does not match bundle leaf")
		}
		return nil

	case header.Kind == "hashedrekord" && header.APIVersion == "0.0.1":
		var spec struct {
			Data *struct {
				Hash *struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"hash"`
			} `json:"data"`
			Signature *struct {
				Content   string `json:"content"`
				PublicKey *struct {
					Content string `json:"content"`
				} `json:"publicKey"`
			} `json:"signature"`
		}
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return err
		}
		if spec.Data == nil || spec.Data.Hash == nil || spec.Signature == nil || spec.Signature.PublicKey == nil {
			return errors.New("invalid hashedrekord v0.0.1 spec")
		}
		if spec.Data.Hash.Algorithm != "sha256" {
			return fmt.Errorf("unsupported hashedrekord v0.0.1 hash algorithm %q", spec.Data.Hash.Algorithm)
		}
		gotHash, err := hex.DecodeString(spec.Data.Hash.Value)
		if err != nil {
			return errors.New("invalid hashedrekord v0.0.1 data hash")
		}
		wantHash := sha256.Sum256(paeBytes)
		if !bytes.Equal(gotHash, wantHash[:]) {
			return errors.New("hashedrekord v0.0.1 data hash does not match DSSE PAE")
		}
		entrySig, err := base64.StdEncoding.DecodeString(spec.Signature.Content)
		if err != nil || !bytes.Equal(entrySig, dsseSig) {
			return errors.New("hashedrekord v0.0.1 signature does not match bundle signature")
		}
		certPEM, err := base64.StdEncoding.DecodeString(spec.Signature.PublicKey.Content)
		if err != nil {
			return errors.New("invalid hashedrekord v0.0.1 certificate base64")
		}
		entryCert, err := parseOnePEMCert(string(certPEM))
		if err != nil || !bytes.Equal(entryCert.Raw, leaf.Raw) {
			return errors.New("hashedrekord v0.0.1 certificate does not match bundle leaf")
		}
		return nil

	case header.Kind == "intoto" && header.APIVersion == "0.0.2":
		var spec struct {
			Content *struct {
				PayloadHash *struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"payloadHash"`
				Envelope *struct {
					Signatures []struct {
						Sig       string `json:"sig"`
						PublicKey string `json:"publicKey"`
					} `json:"signatures"`
				} `json:"envelope"`
			} `json:"content"`
		}
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return err
		}
		if spec.Content == nil || spec.Content.PayloadHash == nil || spec.Content.Envelope == nil || len(spec.Content.Envelope.Signatures) != 1 {
			return errors.New("invalid intoto v0.0.2 spec")
		}
		if spec.Content.PayloadHash.Algorithm != "sha256" {
			return errors.New("unsupported intoto v0.0.2 payloadHash algorithm")
		}
		gotPayloadHash, err := hex.DecodeString(spec.Content.PayloadHash.Value)
		if err != nil {
			return errors.New("invalid intoto v0.0.2 payloadHash")
		}
		wantPayloadHash := sha256.Sum256(dssePayload)
		if !bytes.Equal(gotPayloadHash, wantPayloadHash[:]) {
			return errors.New("intoto v0.0.2 payloadHash does not match bundle payload")
		}
		// Note: intoto v0.0.2 double-base64 encodes sig/publicKey in OpenAPI strfmt.Base64.
		sigRaw, err := base64.StdEncoding.DecodeString(spec.Content.Envelope.Signatures[0].Sig)
		if err != nil {
			return errors.New("invalid intoto v0.0.2 signature")
		}
		if !bytes.Equal(sigRaw, dsseSig) {
			if inner, err2 := base64.StdEncoding.DecodeString(string(sigRaw)); err2 != nil || !bytes.Equal(inner, dsseSig) {
				return errors.New("intoto v0.0.2 signature does not match bundle signature")
			}
		}
		certPEM, err := base64.StdEncoding.DecodeString(spec.Content.Envelope.Signatures[0].PublicKey)
		if err != nil {
			certPEM = []byte(spec.Content.Envelope.Signatures[0].PublicKey)
		}
		entryCert, err := parseOnePEMCert(string(certPEM))
		if err != nil || !bytes.Equal(entryCert.Raw, leaf.Raw) {
			return errors.New("intoto v0.0.2 certificate does not match bundle leaf")
		}
		return nil

	default:
		return fmt.Errorf("unsupported Rekor entry type %s/%s", header.Kind, header.APIVersion)
	}
}
