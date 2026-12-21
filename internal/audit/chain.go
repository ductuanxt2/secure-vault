package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"
)

var GenesisHash = make([]byte, sha256.Size) // 32 zero bytes for seq = 1

type Entry struct {
	Seq        int64
	ActorID    string
	EventType  string
	TargetID   string
	Details    string // canonical JSON bytes as string
	PrevHash   []byte
	EntryHash  []byte
	CreatedAt  time.Time
}

// ComputeEntryHash hashes the chain link and canonical event fields using SHA-256.
func ComputeEntryHash(
	seq int64,
	actorID string,
	eventType string,
	targetID string,
	detailsJSON string,
	prevHash []byte,
	createdAt time.Time,
) ([]byte, error) {
	if len(prevHash) != sha256.Size {
		return nil, fmt.Errorf("invalid prev_hash length: got %d, want %d", len(prevHash), sha256.Size)
	}

	h := sha256.New()
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], uint64(seq))

	_, _ = h.Write(prevHash)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(seqBuf[:])
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(actorID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(eventType))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(targetID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(detailsJSON))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(createdAt.UTC().Format(time.RFC3339Nano)))

	return h.Sum(nil), nil
}

// VerifyChain validates sequential ordering, prev_hash linkage, and entry_hash digests.
func VerifyChain(entries []Entry) error {
	for i, e := range entries {
		expectedPrev := GenesisHash
		if i > 0 {
			expectedPrev = entries[i-1].EntryHash
		}

		if !bytes.Equal(e.PrevHash, expectedPrev) {
			return fmt.Errorf("broken prev_hash link at seq %d", e.Seq)
		}

		expectedEntry, err := ComputeEntryHash(
			e.Seq,
			e.ActorID,
			e.EventType,
			e.TargetID,
			e.Details,
			e.PrevHash,
			e.CreatedAt,
		)
		if err != nil {
			return fmt.Errorf("compute hash at seq %d: %w", e.Seq, err)
		}

		if !bytes.Equal(e.EntryHash, expectedEntry) {
			return fmt.Errorf("tampered entry_hash at seq %d", e.Seq)
		}
	}
	return nil
}