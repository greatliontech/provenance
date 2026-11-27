package provenance

import (
	"bytes"
	"fmt"
)

// ObjectKind names the two signable git object kinds.
type ObjectKind string

const (
	Commit ObjectKind = "commit"
	Tag    ObjectKind = "tag"
)

// ObjectFormat names a git object format — the hash algorithm whose
// form the raw bytes are in. It is caller-stated, never inferred from
// the bytes (REQ-verify-object-formats).
type ObjectFormat string

const (
	SHA1   ObjectFormat = "sha1"
	SHA256 ObjectFormat = "sha256"
)

// Object is a git object presented for verification: its kind, the
// object format its raw bytes are in, and the raw object bytes — the
// git-core content after the "<type> <len>\0" header, exactly as git
// hashes it. Any re-encode through an object parser is not raw and
// would verify bytes the origin never signed (REQ-verify-raw-bytes).
type Object struct {
	Kind   ObjectKind
	Format ObjectFormat
	Raw    []byte
}

func (o Object) validate() error {
	switch o.Kind {
	case Commit, Tag:
	default:
		return fmt.Errorf("provenance: unknown object kind %q", o.Kind)
	}
	switch o.Format {
	case SHA1, SHA256:
	default:
		return fmt.Errorf("provenance: unknown object format %q", o.Format)
	}
	if len(o.Raw) == 0 {
		return fmt.Errorf("provenance: empty object")
	}
	return nil
}

// signatureHeaders are the commit headers carrying a signature, by the
// object format whose form each signs (git's hash-function-transition
// rules): gpgsig the SHA-1 form, gpgsig-sha256 the SHA-256 form.
var signatureHeaders = map[ObjectFormat]string{SHA1: "gpgsig", SHA256: "gpgsig-sha256"}

// signatureOpenings are the line openings git reads as the start of a
// tag's in-body signature: the begin markers of the signature formats
// git knows (git 2.55 gpg-interface.c, openpgp_sigs, x509_sigs and
// ssh_sigs). A line opening with one opens a signature.
var signatureOpenings = [][]byte{
	[]byte("-----BEGIN PGP SIGNATURE-----"),
	[]byte("-----BEGIN PGP MESSAGE-----"),
	[]byte("-----BEGIN SIGNED MESSAGE-----"),
	[]byte("-----BEGIN SSH SIGNATURE-----"),
}

func splitSignature(o Object) (payload, sig []byte, err error) {
	if o.Kind == Tag {
		return splitTag(o.Raw)
	}
	return splitCommit(o.Raw, o.Format)
}

func splitCommit(raw []byte, format ObjectFormat) (payload, sig []byte, err error) {
	payload, hdrSigs, err := splitCommitHeaders(raw, format)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range hdrSigs {
		sig = append(sig, s...)
	}
	return payload, sig, nil
}

func splitCommitHeaders(raw []byte, format ObjectFormat) (payload []byte, sigHeaders [][]byte, err error) {
	header := []byte(signatureHeaders[format] + " ")
	var inSignature, other bool
	for rest := raw; len(rest) > 0; {
		next := len(rest)
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			next = i + 1
		}
		line := rest[:next]
		switch {
		case inSignature && line[0] == ' ':
			sigHeaders[len(sigHeaders)-1] = append(sigHeaders[len(sigHeaders)-1], line[1:]...)
		case bytes.HasPrefix(line, header):
			sigHeaders = append(sigHeaders, append([]byte(nil), line[len(header):]...))
			inSignature = true
			other = false
		case bytes.HasPrefix(line, []byte("gpgsig")):
			inSignature = false
			other = true
		case other && line[0] != ' ':
			other = false
			if line[0] == '\n' {
				line, next = rest, len(rest)
			}
			payload = append(payload, line...)
		default:
			if line[0] == '\n' {
				line, next = rest, len(rest)
			}
			if !other {
				payload = append(payload, line...)
			}
			inSignature = false
		}
		rest = rest[next:]
	}
	if len(sigHeaders) == 0 {
		return nil, nil, fmt.Errorf("provenance: commit is not signed (no %s-form signature)", format)
	}
	return payload, sigHeaders, nil
}

func splitTag(raw []byte) (payload, sig []byte, err error) {
	match := len(raw)
	for i := 0; i < len(raw); {
		line := raw[i:]
		for _, opening := range signatureOpenings {
			if bytes.HasPrefix(line, opening) {
				match = i
				break
			}
		}
		if j := bytes.IndexByte(line, '\n'); j >= 0 {
			i += j + 1
		} else {
			i = len(raw)
		}
	}
	if match == len(raw) {
		return nil, nil, fmt.Errorf("provenance: tag is not signed")
	}
	payload, err = removeSignatureHeaders(raw[:match])
	if err != nil {
		return nil, nil, fmt.Errorf("provenance: split tag: %w", err)
	}
	return payload, raw[match:], nil
}

func removeSignatureHeaders(buf []byte) ([]byte, error) {
	type block struct {
		start, end int
		held       bool
	}
	var blocks [2]block
	current := 0
	inSignature := false
	for i := 0; i < len(buf); {
		next := len(buf)
		if j := bytes.IndexByte(buf[i:], '\n'); j >= 0 {
			next = i + j + 1
		}
		line := buf[i:next]
		switch {
		case inSignature && line[0] == ' ':
			blocks[current].end = next
		case bytes.HasPrefix(line, []byte("gpgsig")):
			for _, format := range []ObjectFormat{SHA1, SHA256} {
				if bytes.HasPrefix(line, []byte(signatureHeaders[format]+" ")) {
					if current == len(blocks) {
						return nil, fmt.Errorf("a third signature header, beyond the two git reads")
					}
					blocks[current] = block{start: i, end: next, held: true}
					inSignature = true
				}
			}
		default:
			if line[0] == '\n' {
				next = len(buf)
			}
			if inSignature && current != len(blocks) {
				current++
			}
			inSignature = false
		}
		i = next
	}
	payload := make([]byte, 0, len(buf))
	from := 0
	for _, b := range blocks {
		if !b.held {
			continue
		}
		payload = append(payload, buf[from:b.start]...)
		from = b.end
	}
	return append(payload, buf[from:]...), nil
}

type candidateSignature struct {
	payload []byte
	sig     []byte
	err     error
}

type armorSpan struct {
	start int
	end   int
	block []byte
}

func extractArmorSpans(text []byte) (spans []armorSpan, clean bool) {
	clean = true
	inBlock := false
	var closeLine []byte
	var blockStart int
	for i := 0; i < len(text); {
		next := len(text)
		if j := bytes.IndexByte(text[i:], '\n'); j >= 0 {
			next = i + j + 1
		}
		line := text[i:next]
		trimmedCR := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if !inBlock {
			if bytes.HasPrefix(trimmedCR, []byte(armorBegin)) && bytes.HasSuffix(trimmedCR, []byte(armorClose)) && len(trimmedCR) > len(armorBegin)+len(armorClose) {
				label := trimmedCR[len(armorBegin) : len(trimmedCR)-len(armorClose)]
				closeLine = append(append([]byte(armorEnd), label...), []byte(armorClose)...)
				inBlock = true
				blockStart = i
			} else if len(bytes.Trim(line, asciiSpace)) != 0 {
				clean = false
			}
		} else {
			if bytes.Equal(trimmedCR, closeLine) {
				spans = append(spans, armorSpan{
					start: blockStart,
					end:   next,
					block: text[blockStart:next],
				})
				inBlock = false
			} else if bytes.HasPrefix(trimmedCR, []byte(armorBegin)) {
				clean = false
			}
		}
		i = next
	}
	if inBlock {
		clean = false
	}
	return spans, clean
}

// splitCandidateSignatures extracts all candidate (payload, signature) pairs
// attached at o's form-specific signature location for existential evaluation
// (REQ-verify-multi-object).
func splitCandidateSignatures(o Object) ([]candidateSignature, error) {
	if o.Kind == Commit {
		payload, hdrSigs, err := splitCommitHeaders(o.Raw, o.Format)
		if err != nil {
			return nil, err
		}
		var out []candidateSignature
		for _, hs := range hdrSigs {
			if len(bytes.Trim(hs, asciiSpace)) == 0 {
				continue
			}
			spans, clean := extractArmorSpans(hs)
			if clean && len(spans) >= 2 && spans[0].start == 0 {
				for _, sp := range spans {
					out = append(out, candidateSignature{payload: payload, sig: sp.block})
				}
			} else {
				out = append(out, candidateSignature{payload: payload, sig: hs})
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("provenance: commit signature header is empty")
		}
		return out, nil
	}

	lastPayload, lastSig, err := splitTag(o.Raw)
	if err != nil {
		return nil, err
	}
	// Locate all line-initial signature openings in the tag body (after headers)
	// and check whether a suffix of 2+ complete armored blocks ends the tag with
	// only ASCII whitespace between/after them.
	bodyStart := 0
	if sep := bytes.Index(o.Raw, []byte("\n\n")); sep >= 0 {
		bodyStart = sep + 2
	}
	var markerStarts []int
	for i := bodyStart; i < len(o.Raw); {
		line := o.Raw[i:]
		for _, opening := range signatureOpenings {
			if bytes.HasPrefix(line, opening) {
				markerStarts = append(markerStarts, i)
				break
			}
		}
		if j := bytes.IndexByte(line, '\n'); j >= 0 {
			i += j + 1
		} else {
			i = len(o.Raw)
		}
	}
	for _, start := range markerStarts {
		spans, clean := extractArmorSpans(o.Raw[start:])
		if !clean || len(spans) < 2 {
			continue
		}
		basePayload, err := removeSignatureHeaders(o.Raw[:start])
		if err != nil {
			return nil, fmt.Errorf("provenance: split tag: %w", err)
		}
		out := make([]candidateSignature, 0, 2*len(spans))
		for i, sp := range spans {
			out = append(out, candidateSignature{payload: basePayload, sig: sp.block})
			if i > 0 {
				prefixPayload, err := removeSignatureHeaders(o.Raw[:start+sp.start])
				if err != nil {
					return nil, fmt.Errorf("provenance: split tag: %w", err)
				}
				out = append(out, candidateSignature{payload: prefixPayload, sig: sp.block})
			}
		}
		if spans[len(spans)-1].end != len(o.Raw)-start {
			out = append(out, candidateSignature{payload: lastPayload, sig: lastSig})
		}
		return out, nil
	}
	return []candidateSignature{{payload: lastPayload, sig: lastSig}}, nil
}
