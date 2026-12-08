package provenance

import (
	"encoding/hex"
	"fmt"
	"testing"
)

func logEntryAnonToProto(le *testLogEntryAnon) (*rekorLogEntry, error) {
	if le == nil {
		return nil, nil
	}
	logID, err := hex.DecodeString(*le.LogID)
	if err != nil {
		return nil, fmt.Errorf("error decoding LogID: %w", err)
	}
	hashes := make([][]byte, 0, len(le.Verification.InclusionProof.Hashes))
	for i, h := range le.Verification.InclusionProof.Hashes {
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("error decoding Verification.InclusionProof.Hashes[%d]: %w", i, err)
		}
		hashes = append(hashes, b)
	}
	rootHash, err := hex.DecodeString(*le.Verification.InclusionProof.RootHash)
	if err != nil {
		return nil, fmt.Errorf("error decoding Verification.InclusionProof.RootHash: %w", err)
	}
	return &rekorLogEntry{
		LogIndex:             *le.LogIndex,
		LogID:                logID,
		Kind:                 "hashedrekord",
		Version:              "0.0.1",
		IntegratedTime:       *le.IntegratedTime,
		SignedEntryTimestamp: le.Verification.SignedEntryTimestamp,
		InclusionProof: &rekorInclusionProof{
			LogIndex:   *le.Verification.InclusionProof.LogIndex,
			RootHash:   rootHash,
			TreeSize:   *le.Verification.InclusionProof.TreeSize,
			Hashes:     hashes,
			Checkpoint: *le.Verification.InclusionProof.Checkpoint,
		},
	}, nil
}

func toAttributes(t *testing.T, tlog *testLogEntryAnon) ([]cmsAttribute, error) {
	t.Helper()
	pb, err := logEntryAnonToProto(tlog)
	if err != nil {
		return nil, err
	}
	pb.CanonicalizedBody = nil
	out := encodeTransparencyLogEntryProto(pb)
	return []cmsAttribute{makeCMSAttribute(t, oidRekorTransparencyLogEntry(), out)}, nil
}
