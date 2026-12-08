package provenance

import (
	"bytes"
	"fmt"
	"slices"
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

// signatureHeader returns the commit header carrying a signature for format
// (git's hash-function-transition rules): gpgsig for SHA-1, gpgsig-sha256 for
// SHA-256.
func signatureHeader(format ObjectFormat) string {
	switch format {
	case SHA1:
		return "gpgsig"
	case SHA256:
		return "gpgsig-sha256"
	default:
		return ""
	}
}

// hasSignatureOpening reports whether line opens with one of the in-body tag
// signature markers git recognizes (git 2.55 gpg-interface.c: openpgp_sigs,
// x509_sigs, and ssh_sigs).
func hasSignatureOpening(line []byte) bool {
	return bytes.HasPrefix(line, []byte("-----BEGIN PGP SIGNATURE-----")) ||
		bytes.HasPrefix(line, []byte("-----BEGIN PGP MESSAGE-----")) ||
		bytes.HasPrefix(line, []byte("-----BEGIN SIGNED MESSAGE-----")) ||
		bytes.HasPrefix(line, []byte("-----BEGIN SSH SIGNATURE-----"))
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
	header := []byte(signatureHeader(format) + " ")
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
		if hasSignatureOpening(line) {
			match = i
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

type sigHeaderBlock struct {
	start, end int
	held       bool
}

func removeSignatureHeaders(buf []byte) ([]byte, error) {
	payload, _, err := removeSignatureHeadersWithBlocks(buf)
	return payload, err
}

func removeSignatureHeadersWithBlocks(buf []byte) ([]byte, [2]sigHeaderBlock, error) {
	var blocks [2]sigHeaderBlock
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
			if bytes.HasPrefix(line, []byte("gpgsig ")) || bytes.HasPrefix(line, []byte("gpgsig-sha256 ")) {
				if current == len(blocks) {
					return nil, blocks, fmt.Errorf("a third signature header, beyond the two git reads")
				}
				blocks[current] = sigHeaderBlock{start: i, end: next, held: true}
				inSignature = true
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
	return append(payload, buf[from:]...), blocks, nil
}

func removedBytesBefore(blocks [2]sigHeaderBlock, pos int) int {
	removed := 0
	for _, b := range blocks {
		if b.held && b.end <= pos {
			removed += b.end - b.start
		}
	}
	return removed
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

// extractTrailingArmorSpans locates the longest clean trailing sequence of at
// least two complete armored blocks in raw[bodyStart:] whose earliest block
// starts with a recognized git tag signature opening, in a single linear
// backward pass.
func extractTrailingArmorSpans(raw []byte, bodyStart int) (start int, spans []armorSpan) {
	pos := len(raw)
	inBlock := false
	var openLine, closeLine []byte
	blockEnd := 0
	var rev []armorSpan
	for pos > bodyStart {
		searchEnd := pos
		if raw[pos-1] == '\n' {
			searchEnd = pos - 1
		}
		lineStart := bodyStart
		if idx := bytes.LastIndexByte(raw[bodyStart:searchEnd], '\n'); idx >= 0 {
			lineStart = bodyStart + idx + 1
		}
		line := raw[lineStart:pos]
		lineEnd := pos
		pos = lineStart
		trimmedCR := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if !inBlock {
			if bytes.HasPrefix(trimmedCR, []byte(armorEnd)) && bytes.HasSuffix(trimmedCR, []byte(armorClose)) && len(trimmedCR) > len(armorEnd)+len(armorClose) {
				label := trimmedCR[len(armorEnd) : len(trimmedCR)-len(armorClose)]
				openLine = append(append([]byte(armorBegin), label...), []byte(armorClose)...)
				closeLine = trimmedCR
				blockEnd = lineEnd
				inBlock = true
			} else if len(bytes.Trim(line, asciiSpace)) != 0 {
				break
			}
		} else {
			if bytes.Equal(trimmedCR, openLine) {
				rev = append(rev, armorSpan{
					start: lineStart,
					end:   blockEnd,
					block: raw[lineStart:blockEnd],
				})
				inBlock = false
			} else if bytes.HasPrefix(trimmedCR, []byte(armorBegin)) || bytes.Equal(trimmedCR, closeLine) {
				break
			}
		}
	}
	slices.Reverse(rev)
	first := 0
	for first < len(rev) && !hasSignatureOpening(raw[rev[first].start:]) {
		first++
	}
	rev = rev[first:]
	if len(rev) < 2 {
		return 0, nil
	}
	start = rev[0].start
	for i := range rev {
		rev[i].start -= start
		rev[i].end -= start
	}
	return start, rev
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
	bodyStart := 0
	if sep := bytes.Index(o.Raw, []byte("\n\n")); sep >= 0 {
		bodyStart = sep + 2
	}
	start, spans := extractTrailingArmorSpans(o.Raw, bodyStart)
	if len(spans) < 2 {
		return []candidateSignature{{payload: lastPayload, sig: lastSig}}, nil
	}
	lastPrefixEnd := start + spans[len(spans)-1].start
	stripped, blocks, err := removeSignatureHeadersWithBlocks(o.Raw[:lastPrefixEnd])
	if err != nil {
		return nil, fmt.Errorf("provenance: split tag: %w", err)
	}
	baseEnd := start - removedBytesBefore(blocks, start)
	basePayload := stripped[:baseEnd:baseEnd]
	out := make([]candidateSignature, 0, 2*len(spans)+1)
	for i, sp := range spans {
		out = append(out, candidateSignature{payload: basePayload, sig: sp.block})
		if i > 0 {
			pos := start + sp.start
			prefixEnd := pos - removedBytesBefore(blocks, pos)
			out = append(out, candidateSignature{payload: stripped[:prefixEnd:prefixEnd], sig: sp.block})
		}
	}
	if spans[len(spans)-1].end != len(o.Raw)-start {
		out = append(out, candidateSignature{payload: lastPayload, sig: lastSig})
	}
	return out, nil
}
