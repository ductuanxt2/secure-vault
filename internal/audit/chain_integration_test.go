package audit

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuditLogAppendAndVerifyIntegration(t *testing.T) {
	appDSN := os.Getenv("DATABASE_URL")
	adminDSN := os.Getenv("ADMIN_DATABASE_URL")
	if appDSN == "" || adminDSN == "" {
		t.Skip("DATABASE_URL and ADMIN_DATABASE_URL must be set for audit integration test")
	}

	ctx := context.Background()
	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("connect app pool: %v", err)
	}
	defer appPool.Close()

	adminPool, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin pool: %v", err)
	}
	defer adminPool.Close()

	// Start with a clean audit_logs table for deterministic chain testing.
	if _, err := adminPool.Exec(ctx, "TRUNCATE TABLE audit_logs RESTART IDENTITY"); err != nil {
		t.Skipf("truncate audit_logs failed (table or trigger not applied yet): %v", err)
	}

	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for i := 0; i < 3; i++ {
		if _, err := AppendTx(ctx, tx, AppendInput{
			EventType: "vault.item.create",
			Details:   map[string]int{"step": i},
		}); err != nil {
			t.Fatalf("AppendTx %d failed: %v", i, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit tx: %v", err)
	}

	entries, err := ListEntries(ctx, appPool)
	if err != nil {
		t.Fatalf("ListEntries failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if err := VerifyChain(entries); err != nil {
		t.Fatalf("expected valid chain, got: %v", err)
	}

	// Verify runtime 'data' role cannot UPDATE or DELETE audit_logs.
	if _, err := appPool.Exec(ctx, "UPDATE audit_logs SET event_type = 'tampered' WHERE seq = 1"); err == nil {
		t.Fatal("expected UPDATE by data role to fail")
	}
	if _, err := appPool.Exec(ctx, "DELETE FROM audit_logs WHERE seq = 2"); err == nil {
		t.Fatal("expected DELETE by data role to fail")
	}

	// Simulate tampering as admin (disable trigger only if present, mutate, verify failure).
	_, _ = adminPool.Exec(ctx, "ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_immutable")
	if _, err := adminPool.Exec(ctx, "UPDATE audit_logs SET event_type = 'tampered' WHERE seq = 2"); err != nil {
		t.Fatalf("admin tamper update failed: %v", err)
	}
	_, _ = adminPool.Exec(ctx, "ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_immutable")

	tamperedEntries, err := ListEntries(ctx, appPool)
	if err != nil {
		t.Fatalf("ListEntries after tamper failed: %v", err)
	}
	if err := VerifyChain(tamperedEntries); err == nil {
		t.Fatal("expected VerifyChain to detect tampered row")
	}
}