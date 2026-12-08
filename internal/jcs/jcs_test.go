package jcs

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

func TestMain(m *testing.M) {
	flag.Parse()
	if f := flag.Lookup("rapid.seed"); f != nil && f.Value.String() == "0" {
		if err := flag.Set("rapid.seed", "1"); err != nil {
			panic(err)
		}
	}
	if flag.Lookup("rapid.nofailfile") != nil {
		if err := flag.Set("rapid.nofailfile", "true"); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}

func TestCanonicalizeJSONVectors(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "UTF-16 code unit ordering: supplementary plane before U+E000",
			in:   `{"` + "\ue000" + `":1,"` + "\U0001f600" + `":2,"a":3}`,
			want: `{"a":3,"` + "\U0001f600" + `":2,"` + "\ue000" + `":1}`,
		},
		{
			name: "RFC 8785 §3.2.3 key sorting sample",
			in: `{
				"\u20ac": "Euro Sign",
				"\r": "Carriage Return",
				"\ufb33": "Hebrew Letter Dalet With Dagesh",
				"1": "One",
				"\ud83d\ude00": "Emoji: Grinning Face",
				"\u0080": "Control",
				"\u00f6": "Latin Small Letter O With Diaeresis"
			}`,
			want: `{"\r":"Carriage Return","1":"One","` + "\u0080" + `":"Control","` + "\u00f6" + `":"Latin Small Letter O With Diaeresis","` + "\u20ac" + `":"Euro Sign","` + "\U0001f600" + `":"Emoji: Grinning Face","` + "\ufb33" + `":"Hebrew Letter Dalet With Dagesh"}`,
		},
		{
			name: "control character escaping and HTML unescaped",
			in:   `{"s":"\u0000\u0008\u0009\u000a\u000c\u000d\u001f\"\\/<>&"}`,
			want: `{"s":"\u0000\b\t\n\f\r\u001f\"\\/<>&"}`,
		},
		{
			name: "ES6 Number.prototype.toString(10) boundaries and underflow",
			in:   `[0, -0, -0.0, 1e-400, -1e-400, 1e20, 1e21, 1e-6, 1e-7, -1e-7, 4.50, 2e-3, 333333333.33333329]`,
			want: `[0,0,0,0,0,100000000000000000000,1e+21,0.000001,1e-7,-1e-7,4.5,0.002,333333333.3333333]`,
		},
		{
			name: "IEEE-754 2^53 safe-integer boundary",
			in:   `[9007199254740991, 9007199254740992, 9007199254740993, -9007199254740993]`,
			want: `[9007199254740991,9007199254740992,9007199254740992,-9007199254740992]`,
		},
		{
			name: "escaped literal backslash before uD800 is valid text",
			in:   `{"s":"\\ud800"}`,
			want: `{"s":"\\ud800"}`,
		},
		{
			name: "booleans, null, empty containers",
			in:   ` { "z" : [ true , false , null , { } , [ ] ] } `,
			want: `{"z":[true,false,null,{},[]]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tc.in))
			if err != nil {
				t.Fatalf("Canonicalize(%q): %v", tc.in, err)
			}
			if string(got) != tc.want {
				t.Fatalf("Canonicalize:\n got %s\nwant %s", got, tc.want)
			}
		})
	}

	rejects := map[string][]byte{
		"empty":                   nil,
		"trailing token":          []byte(`{"a":1} {"b":2}`),
		"duplicate keys":          []byte(`{"a":1,"a":2}`),
		"unescaped duplicate key": []byte(`{"a":1,"\u0061":2}`),
		"lone surrogate":          []byte(`{"s":"\ud800"}`),
		"lone low surrogate":      []byte(`{"s":"\udfff"}`),
		"high+non-low escape":     []byte(`{"s":"\ud800\u0041"}`),
		"invalid UTF-8":           append([]byte(`{"s":"`), 0xff, '"', '}'),
		"overflow float":          []byte(`[1e400]`),
		"truncated":               []byte(`{"a":`),
	}
	for name, raw := range rejects {
		t.Run("reject "+name, func(t *testing.T) {
			if got, err := Canonicalize(raw); err == nil {
				t.Fatalf("Canonicalize(%q) = %s, want error", raw, got)
			}
		})
	}
}

func TestCanonicalizeJSONIdempotentAndOrderInvariantProperty(t *testing.T) {
	var drawValue func(rt *rapid.T, depth int) (string, string)
	drawKey := rapid.OneOf(
		rapid.StringMatching(`[A-Za-z0-9_]{0,8}`),
		rapid.SampledFrom([]string{"\u0000", "\n", "\t", "\u00e9", "\u20ac", "\ue000", "\U0001f600", `<tag>&"/\`}),
	)
	drawValue = func(rt *rapid.T, depth int) (string, string) {
		maxKind := 5
		if depth >= 2 {
			maxKind = 3
		}
		switch rapid.IntRange(0, maxKind).Draw(rt, "kind") {
		case 0:
			return "null", " null "
		case 1:
			if rapid.Bool().Draw(rt, "bool") {
				return "true", "\ttrue\n"
			}
			return "false", " false "
		case 2:
			f := rapid.SampledFrom([]float64{
				0, -0.0, 1, -1, 42.5, 0.000001, 1e-7, -1e-7, 1e20, 1e21, -1e21, 123456.789,
			}).Draw(rt, "num")
			a := fmt.Sprintf("%g", f)
			b := fmt.Sprintf("%.17e", f)
			return a, b
		case 3:
			s := drawKey.Draw(rt, "str")
			b1, _ := json.Marshal(s)
			return string(b1), " " + string(b1) + " "
		case 4:
			n := rapid.IntRange(0, 4).Draw(rt, "arrLen")
			var p1, p2 bytes.Buffer
			p1.WriteByte('[')
			p2.WriteString(" [ ")
			for i := range n {
				if i > 0 {
					p1.WriteByte(',')
					p2.WriteString(" , ")
				}
				v1, v2 := drawValue(rt, depth+1)
				p1.WriteString(v1)
				p2.WriteString(v2)
			}
			p1.WriteByte(']')
			p2.WriteString(" ] ")
			return p1.String(), p2.String()
		default:
			n := rapid.IntRange(0, 4).Draw(rt, "objLen")
			type kv struct{ k, v1, v2 string }
			seen := make(map[string]bool, n)
			var items []kv
			for range n {
				k := drawKey.Draw(rt, "key")
				if seen[k] {
					continue
				}
				seen[k] = true
				v1, v2 := drawValue(rt, depth+1)
				items = append(items, kv{k, v1, v2})
			}
			var o1, o2 bytes.Buffer
			o1.WriteByte('{')
			for i, it := range items {
				if i > 0 {
					o1.WriteByte(',')
				}
				kb, _ := json.Marshal(it.k)
				o1.Write(kb)
				o1.WriteByte(':')
				o1.WriteString(it.v1)
			}
			o1.WriteByte('}')

			perm := slices.Clone(items)
			rng := rand.New(rand.NewPCG(rapid.Uint64().Draw(rt, "permSeed"), 1))
			rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
			o2.WriteString("{\n")
			for i, it := range perm {
				if i > 0 {
					o2.WriteString(" ,\n")
				}
				kb, _ := json.Marshal(it.k)
				o2.Write(kb)
				o2.WriteString(" : ")
				o2.WriteString(it.v2)
			}
			o2.WriteString("\n}")
			return o1.String(), o2.String()
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		a, b := drawValue(rt, 0)
		ca, err := Canonicalize([]byte(a))
		if err != nil {
			t.Fatalf("Canonicalize(a=%s): %v", a, err)
		}
		cb, err := Canonicalize([]byte(b))
		if err != nil {
			t.Fatalf("Canonicalize(b=%s): %v", b, err)
		}
		if !bytes.Equal(ca, cb) {
			t.Fatalf("equivalent JSON values canonicalized differently:\na=%s -> %s\nb=%s -> %s", a, ca, b, cb)
		}
		idem, err := Canonicalize(ca)
		if err != nil || !bytes.Equal(ca, idem) {
			t.Fatalf("not idempotent: %s -> %s (%v)", ca, idem, err)
		}
	})
}
