package audit

import (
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
	Details   any     // marshaled to JSON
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

	var detailsBytes []byte
	if in.Details == nil {
		detailsBytes = []byte("{}")
	} else {
		detailsBytes, err = json.Marshal(in.Details)
		if err != nil {
			return Entry{}, fmt.Errorf("marshal audit details: %w", err)
		}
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
		string(detailsBytes),
		prevHash,
		createdAt,
	)
	if err != nil {
		return Entry{}, err
	}

	var inserted Entry
	var dbActor, dbTarget *string
	var dbDetails []byte

	err = tx.QueryRow(ctx, `
		INSERT INTO audit_logs (
			seq, actor_id, event_type, target_id, details_json, prev_hash, entry_hash, created_at
		)
		VALUES ($1, $2::uuid, $3, $4::uuid, $5::jsonb, $6, $7, $8)
		RETURNING seq, actor_id::text, event_type, target_id::text, details_json, prev_hash, entry_hash, created_at
	`,
		nextSeq,
		in.ActorID,
		in.EventType,
		in.TargetID,
		string(detailsBytes),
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
	inserted.Details = string(dbDetails)
	inserted.CreatedAt = inserted.CreatedAt.UTC()

	return inserted, nil
}

// ListEntries returns all audit log rows ordered by seq ascending.
func ListEntries(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) ([]Entry, error) {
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
		if err := rows.Scan(
			&e.Seq,
			&e.ActorID,
			&e.EventType,
			&e.TargetID,
			&e.Details,
			&e.PrevHash,
			&e.EntryHash,
			&e.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
		}
		e.CreatedAt = e.CreatedAt.UTC()
		entries = append(entries, e)
	}
	return entries, rows.Err()
}