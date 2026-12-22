package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const auditChainLockKey int64 = 781042913512

type AppendInput struct {
	ActorID   *string // nil for unauthenticated/system events
	EventType string
	TargetID  *string // nil when no target row applies
	Details   any     // marshaled to canonical JSON
}

type QueryRunner interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func canonicalJSON(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "{}", nil
	}

	var decoded any
	if err := json.Unmarshal(trimmed, &decoded); err != nil {
		// Fall back to compaction if non-standard JSON is ever encountered.
		var buf bytes.Buffer
		if compErr := json.Compact(&buf, trimmed); compErr != nil {
			return "", fmt.Errorf("canonicalize json: %w", err)
		}
		return buf.String(), nil
	}

	canonical, err := json.Marshal(decoded)
	if err != nil {
		return "", fmt.Errorf("marshal canonical json: %w", err)
	}
	return string(canonical), nil
}

// AppendTx appends a new hash-chained audit entry inside tx.
func AppendTx(ctx context.Context, tx pgx.Tx, in AppendInput) (Entry, error) {
	if in.EventType == "" {
		return Entry{}, fmt.Errorf("event_type is required")
	}

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", auditChainLockKey); err != nil {
		return Entry{}, fmt.Errorf("acquire audit chain lock: %w", err)
	}

	var lastSeq int64
	var lastHash []byte
	err := tx.QueryRow(ctx, `
		SELECT seq, entry_hash
		FROM audit_logs
		ORDER BY seq DESC
		LIMIT 1
	`).Scan(&lastSeq, &lastHash)

	prevHash := make([]byte, len(GenesisHash))
	copy(prevHash, GenesisHash)
	nextSeq := int64(1)

	if err == nil {
		nextSeq = lastSeq + 1
		prevHash = lastHash
	} else if err != pgx.ErrNoRows {
		return Entry{}, fmt.Errorf("read latest audit entry: %w", err)
	}

	var rawDetails []byte
	if in.Details == nil {
		rawDetails = []byte("{}")
	} else {
		rawDetails, err = json.Marshal(in.Details)
		if err != nil {
			return Entry{}, fmt.Errorf("marshal audit details: %w", err)
		}
	}

	canonicalDetails, err := canonicalJSON(rawDetails)
	if err != nil {
		return Entry{}, err
	}

	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	actorStr := ""
	if in.ActorID != nil {
		actorStr = *in.ActorID
	}
	targetStr := ""
	if in.TargetID != nil {
		targetStr = *in.TargetID
	}

	entryHash, err := ComputeEntryHash(
		nextSeq,
		actorStr,
		in.EventType,
		targetStr,
		canonicalDetails,
		prevHash,
		createdAt,
	)
	if err != nil {
		return Entry{}, err
	}

	var inserted Entry
	var dbActor, dbTarget *string
	var dbDetails string

	err = tx.QueryRow(ctx, `
		INSERT INTO audit_logs (
			seq, actor_id, event_type, target_id, details_json, prev_hash, entry_hash, created_at
		)
		VALUES ($1, $2::uuid, $3, $4::uuid, $5::jsonb, $6, $7, $8)
		RETURNING seq, actor_id::text, event_type, target_id::text, details_json::text, prev_hash, entry_hash, created_at
	`,
		nextSeq,
		in.ActorID,
		in.EventType,
		in.TargetID,
		canonicalDetails,
		prevHash,
		entryHash,
		createdAt,
	).Scan(
		&inserted.Seq,
		&dbActor,
		&inserted.EventType,
		&dbTarget,
		&dbDetails,
		&inserted.PrevHash,
		&inserted.EntryHash,
		&inserted.CreatedAt,
	)
	if err != nil {
		return Entry{}, fmt.Errorf("insert audit log: %w", err)
	}

	if dbActor != nil {
		inserted.ActorID = *dbActor
	}
	if dbTarget != nil {
		inserted.TargetID = *dbTarget
	}

	normalizedDBDetails, err := canonicalJSON([]byte(dbDetails))
	if err != nil {
		return Entry{}, err
	}
	inserted.Details = normalizedDBDetails
	inserted.CreatedAt = inserted.CreatedAt.UTC()

	return inserted, nil
}

// ListEntries returns all audit log rows ordered by seq ascending with canonicalized Details.
func ListEntries(ctx context.Context, q QueryRunner) ([]Entry, error) {
	rows, err := q.Query(ctx, `
		SELECT seq, COALESCE(actor_id::text, ''), event_type, COALESCE(target_id::text, ''),
		       details_json::text, prev_hash, entry_hash, created_at
		FROM audit_logs
		ORDER BY seq ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query audit logs: %w", err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		var e Entry
		var rawDetails string
		if err := rows.Scan(
			&e.Seq,
			&e.ActorID,
			&e.EventType,
			&e.TargetID,
			&rawDetails,
			&e.PrevHash,
			&e.EntryHash,
			&e.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
		}

		canonicalDetails, err := canonicalJSON([]byte(rawDetails))
		if err != nil {
			return nil, err
		}
		e.Details = canonicalDetails
		e.CreatedAt = e.CreatedAt.UTC()
		entries = append(entries, e)
	}
	return entries, rows.Err()
}