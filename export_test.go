package provenance

import (
	"bytes"
	"testing"
)

// The internal test helpers the external test package shares, so the
// fixtures and object builders are spelled once.
var (
	MinimalTagPayload    = minimalTagPayload
	MinimalCommitPayload = minimalCommitPayload
	CommitSignedWith     = commitSignedWith
	ReadFixture          = readFixture
	PGPArmor             = pgpArmor
	JoinCommitRaw        = joinCommitRaw
	JoinTagRaw           = joinTagRaw
)

// JoinMultiHeaderCommitRaw inserts multiple signature headers of format's name
// into payload so multi-header commits can be tested in external test packages.
func JoinMultiHeaderCommitRaw(payload []byte, format ObjectFormat, sigs ...[]byte) []byte {
	name := signatureHeaders[format]
	var hdr bytes.Buffer
	for _, sig := range sigs {
		for i, line := range bytes.SplitAfter(sig, []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			if i == 0 {
				hdr.WriteString(name)
			}
			hdr.WriteByte(' ')
			hdr.Write(line)
			if line[len(line)-1] != '\n' {
				hdr.WriteByte('\n')
			}
		}
	}
	insertAt := len(payload)
	if sep := bytes.Index(payload, []byte("\n\n")); sep >= 0 {
		insertAt = sep + 1
	} else if len(payload) > 0 && payload[0] == '\n' {
		insertAt = 0
	}
	out := make([]byte, 0, len(payload)+hdr.Len())
	out = append(out, payload[:insertAt]...)
	out = append(out, hdr.Bytes()...)
	out = append(out, payload[insertAt:]...)
	return out
}

// PinnedSSH parses the lines as pinned SSH keys, failing the test on
// any it cannot.
func PinnedSSH(t *testing.T, lines ...string) []PinnedKey {
	t.Helper()
	keys := make([]PinnedKey, 0, len(lines))
	for _, l := range lines {
		k, err := ParsePinnedKey(SSH, l)
		if err != nil {
			t.Fatalf("ParsePinnedKey: %v", err)
		}
		keys = append(keys, k)
	}
	return keys
}
