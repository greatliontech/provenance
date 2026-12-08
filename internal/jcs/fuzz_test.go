package jcs

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"unicode/utf8"
)

func FuzzCanonicalize(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`true`),
		[]byte(`false`),
		[]byte(`0`),
		[]byte(`-0`),
		[]byte(`1e-324`),
		[]byte(`1e-400`),
		[]byte(`1e308`),
		[]byte(`9007199254740993`),
		[]byte(`{"b":1,"a":2}`),
		[]byte(`{"\uD834\uDD1E":1,"\uE000":2}`),
		[]byte(`"\uD800"`),
		[]byte(`"\uDC00"`),
		[]byte(`"\uD800\u0041"`),
		[]byte(`"\u0000\u001f"`),
		[]byte(`{"nested":{"arr":[1,-0.0,1e20,1e-7,"hello\n\t\"\\"]}}`),
		[]byte(`{invalid`),
		[]byte(`{"dup":1,"dup":2}`),
		[]byte(`1e9999`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		orig := append([]byte(nil), data...)
		out, err := Canonicalize(data)
		if !bytes.Equal(data, orig) {
			t.Fatal("Canonicalize mutated input buffer")
		}
		if err != nil {
			return
		}
		if !utf8.Valid(out) {
			t.Fatalf("Canonicalize produced invalid UTF-8: %q", out)
		}
		if !json.Valid(out) {
			t.Fatalf("Canonicalize produced invalid JSON: %q", out)
		}
		// RFC 8785 §3.2.1: no insignificant ASCII whitespace outside JSON strings.
		inStr := false
		escaped := false
		for _, c := range out {
			if inStr {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
				} else if c == '"' {
					inStr = false
				}
				continue
			}
			if c == '"' {
				inStr = true
				continue
			}
			if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				t.Fatalf("Canonicalize emitted unquoted whitespace 0x%02x in %q", c, out)
			}
		}
		// RFC 8785 canonicalization must be idempotent.
		out2, err := Canonicalize(out)
		if err != nil {
			t.Fatalf("second Canonicalize failed on valid output %q: %v", out, err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("Canonicalize not idempotent:\nfirst:  %q\nsecond: %q", out, out2)
		}
		// Semantic equivalence with encoding/json whenever input parses cleanly.
		var v2 any
		if err := json.Unmarshal(out, &v2); err != nil {
			t.Fatalf("json.Unmarshal(out) failed: %v", err)
		}
		var v1 any
		if err := json.Unmarshal(data, &v1); err == nil {
			if !reflect.DeepEqual(v1, v2) {
				t.Fatalf("semantic mismatch:\ninput: %q -> %#v\nout:   %q -> %#v", data, v1, out, v2)
			}
		}
	})
}
