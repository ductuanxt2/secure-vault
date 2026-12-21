package audit

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func buildValidChain(t *testing.T, count int) []Entry {
	t.Helper()

	baseTime := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	prevHash := bytes.Clone(GenesisHash)
	entries := make([]Entry, 0, count)

	for i := 1; i <= count; i++ {
		seq := int64(i)
		createdAt := baseTime.Add(time.Duration(i) * time.Minute)
		actorID := "11111111-1111-1111-1111-111111111111"
		eventType := "vault.item.create"
		targetID := "22222222-2222-2222-2222-222222222222"
		details := `{"secret_name":"api-key"}`

		entryHash, err := ComputeEntryHash(seq, actorID, eventType, targetID, details, prevHash, createdAt)
		if err != nil {
			t.Fatalf("ComputeEntryHash(seq=%d) failed: %v", seq, err)
		}

		entry := Entry{
			Seq:       seq,
			ActorID:   actorID,
			EventType: eventType,
			TargetID:  targetID,
			Details:   details,
			PrevHash:  bytes.Clone(prevHash),
			EntryHash: entryHash,
			CreatedAt: createdAt,
		}
		entries = append(entries, entry)
		prevHash = entryHash
	}

	return entries
}

func TestVerifyChainValid(t *testing.T) {
	entries := buildValidChain(t, 4)
	if err := VerifyChain(entries); err != nil {
		t.Fatalf("expected valid chain, got error: %v", err)
	}
}

func TestVerifyChainDetectsPayloadTamper(t *testing.T) {
	entries := buildValidChain(t, 3)
	entries[1].Details = `{"secret_name":"tampered"}`

	err := VerifyChain(entries)
	if err == nil {
		t.Fatal("expected error when details are tampered")
	}
	if !strings.Contains(err.Error(), "tampered entry_hash at seq 2") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyChainDetectsEntryHashTamper(t *testing.T) {
	entries := buildValidChain(t, 3)
	entries[0].EntryHash[0] ^= 0xff

	err := VerifyChain(entries)
	if err == nil {
		t.Fatal("expected error when entry_hash is tampered")
	}
	if !strings.Contains(err.Error(), "tampered entry_hash at seq 1") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyChainDetectsDeletedRow(t *testing.T) {
	entries := buildValidChain(t, 4)
	// Remove seq 2 so seq 3's prev_hash no longer matches seq 1's entry_hash.
	entriesWithoutSeq2 := []Entry{entries[0], entries[2], entries[3]}

	err := VerifyChain(entriesWithoutSeq2)
	if err == nil {
		t.Fatal("expected error when a middle row is deleted")
	}
	if !strings.Contains(err.Error(), "broken prev_hash link at seq 3") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestComputeEntryHashRejectsInvalidPrevHashLen(t *testing.T) {
	_, err := ComputeEntryHash(
		1,
		"actor",
		"login",
		"",
		"{}",
		[]byte("short"),
		time.Now().UTC(),
	)
	if err == nil {
		t.Fatal("expected error for invalid prev_hash length")
	}
}