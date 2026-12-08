// Package jcs implements the RFC 8785 JSON Canonicalization Scheme (JCS).
package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Canonicalize transforms raw JSON bytes into their deterministic RFC 8785
// JSON Canonicalization Scheme (JCS) representation.
func Canonicalize(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("provenance: jcs: input is not valid UTF-8")
	}
	if err := rejectLoneSurrogateEscapes(raw); err != nil {
		return nil, fmt.Errorf("provenance: jcs: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := readJCSValue(dec)
	if err != nil {
		return nil, fmt.Errorf("provenance: jcs: %w", err)
	}
	if tok, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("provenance: jcs: unexpected trailing token %v (%v)", tok, err)
	}
	var out bytes.Buffer
	out.Grow(len(raw))
	if err := writeJCSValue(&out, val); err != nil {
		return nil, fmt.Errorf("provenance: jcs: %w", err)
	}
	return out.Bytes(), nil
}

// rejectLoneSurrogateEscapes enforces RFC 8785 §3.1 / RFC 7493 §2.1 by
// rejecting unpaired UTF-16 surrogate \uXXXX escapes inside JSON string
// literals before encoding/json can silently replace them with U+FFFD.
func rejectLoneSurrogateEscapes(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return nil
		}
		esc := raw[i+1]
		if esc != 'u' {
			i++
			continue
		}
		u1, ok := parseHex4(raw, i+2)
		if !ok {
			return nil
		}
		i += 5
		if u1 >= 0xdc00 && u1 <= 0xdfff {
			return fmt.Errorf("lone low surrogate \\u%04x in JSON string", u1)
		}
		if u1 >= 0xd800 && u1 <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return fmt.Errorf("unpaired high surrogate \\u%04x in JSON string", u1)
			}
			u2, ok := parseHex4(raw, i+3)
			if !ok {
				return nil
			}
			if u2 < 0xdc00 || u2 > 0xdfff {
				return fmt.Errorf("unpaired high surrogate \\u%04x followed by \\u%04x", u1, u2)
			}
			i += 6
		}
	}
	return nil
}

func parseHex4(b []byte, pos int) (uint16, bool) {
	if pos+4 > len(b) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b[pos:pos+4]), 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

type jcsMember struct {
	key   string
	u16   []uint16
	value any
}

type jcsObject []jcsMember

func readJCSValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("unexpected end of JSON input")
		}
		return nil, err
	}
	return readJCSToken(dec, tok)
}

func readJCSToken(dec *json.Decoder, tok json.Token) (any, error) {
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			var members jcsObject
			seen := make(map[string]struct{})
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("expected string key, got %T", kt)
				}
				if _, dup := seen[key]; dup {
					return nil, fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				elem, err := readJCSValue(dec)
				if err != nil {
					return nil, err
				}
				members = append(members, jcsMember{
					key:   key,
					u16:   utf16.Encode([]rune(key)),
					value: elem,
				})
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim('}') {
				return nil, fmt.Errorf("expected '}', got %v", end)
			}
			slices.SortFunc(members, func(a, b jcsMember) int {
				return slices.Compare(a.u16, b.u16)
			})
			return members, nil
		case '[':
			var elems []any
			for dec.More() {
				elem, err := readJCSValue(dec)
				if err != nil {
					return nil, err
				}
				elems = append(elems, elem)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim(']') {
				return nil, fmt.Errorf("expected ']', got %v", end)
			}
			return elems, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", v)
		}
	case bool, string, json.Number, nil:
		return v, nil
	default:
		return nil, fmt.Errorf("unsupported JSON token %T", tok)
	}
}

func writeJCSValue(out *bytes.Buffer, val any) error {
	switch v := val.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if v {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case string:
		writeJCSString(out, v)
	case json.Number:
		s, err := formatJCSNumber(string(v))
		if err != nil {
			return err
		}
		out.WriteString(s)
	case []any:
		out.WriteByte('[')
		for i, elem := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeJCSValue(out, elem); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case jcsObject:
		out.WriteByte('{')
		for i, m := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			writeJCSString(out, m.key)
			out.WriteByte(':')
			if err := writeJCSValue(out, m.value); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JCS value %T", val)
	}
	return nil
}

func writeJCSString(out *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	out.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\b':
			out.WriteString(`\b`)
		case '\t':
			out.WriteString(`\t`)
		case '\n':
			out.WriteString(`\n`)
		case '\f':
			out.WriteString(`\f`)
		case '\r':
			out.WriteString(`\r`)
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		default:
			if c < 0x20 {
				out.WriteString(`\u00`)
				out.WriteByte(hexDigits[c>>4])
				out.WriteByte(hexDigits[c&0x0f])
			} else {
				out.WriteByte(c)
			}
		}
	}
	out.WriteByte('"')
}

// formatJCSNumber formats a JSON number according to RFC 8785 §3.2.2.3
// (ECMAScript Number.prototype.toString(10)).
func formatJCSNumber(lexeme string) (string, error) {
	const maxSafeInt = (1 << 53) - 1
	if !strings.ContainsAny(lexeme, ".eE") {
		if iv, err := strconv.ParseInt(lexeme, 10, 64); err == nil && iv >= -maxSafeInt && iv <= maxSafeInt {
			if iv == 0 {
				return "0", nil
			}
			return strconv.FormatInt(iv, 10), nil
		}
	}
	f, err := strconv.ParseFloat(lexeme, 64)
	if err != nil {
		if !errors.Is(err, strconv.ErrRange) || f != 0 {
			return "", fmt.Errorf("non-representable IEEE-754 number %q", lexeme)
		}
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-representable IEEE-754 number %q", lexeme)
	}
	if f == 0 {
		return "0", nil
	}
	neg := f < 0
	if neg {
		f = -f
	}
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expStr, ok := strings.Cut(sci, "e")
	if !ok {
		return "", fmt.Errorf("unexpected float format %q", sci)
	}
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return "", err
	}
	digits := strings.ReplaceAll(mant, ".", "")
	k := len(digits)
	n := exp + 1

	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	switch {
	case k <= n && n <= 21:
		b.WriteString(digits)
		for range n - k {
			b.WriteByte('0')
		}
	case 0 < n && n <= 21:
		b.WriteString(digits[:n])
		b.WriteByte('.')
		b.WriteString(digits[n:])
	case -5 <= n && n <= 0:
		b.WriteString("0.")
		for range -n {
			b.WriteByte('0')
		}
		b.WriteString(digits)
	default:
		b.WriteByte(digits[0])
		if k > 1 {
			b.WriteByte('.')
			b.WriteString(digits[1:])
		}
		b.WriteByte('e')
		if exp >= 0 {
			b.WriteByte('+')
			b.WriteString(strconv.Itoa(exp))
		} else {
			b.WriteString(strconv.Itoa(exp))
		}
	}
	return b.String(), nil
}
