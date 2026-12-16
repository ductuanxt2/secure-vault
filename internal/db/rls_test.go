package db

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func testDatabaseURL(t *testing.T) string {
	t.Helper()
	v := os.Getenv("DATABASE_URL")
	if v == "" {
		t.Skip("DATABASE_URL not set; skipping RLS integration test")
	}
	return v
}

func TestRowLevelSecurityIsolation(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(ctx, testDatabaseURL(t))
	if err != nil {
		t.Skipf("skipping RLS integration test (postgres not reachable): %v", err)
	}
	defer store.Close()

	var userA, userB string
	// Insert two test users using a transaction where RLS only applies to vault_items.
	err = store.WithUserTx(ctx, "", func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`INSERT INTO users (email, auth_hash, kdf_salt)
			 VALUES ('rls-a@example.com', 'hash_a', '\x01020304')
			 ON CONFLICT (email) DO UPDATE SET auth_hash = EXCLUDED.auth_hash
			 RETURNING id::text`,
		).Scan(&userA); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx,
			`INSERT INTO users (email, auth_hash, kdf_salt)
			 VALUES ('rls-b@example.com', 'hash_b', '\x05060708')
			 ON CONFLICT (email) DO UPDATE SET auth_hash = EXCLUDED.auth_hash
			 RETURNING id::text`,
		).Scan(&userB); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed users failed: %v", err)
	}

	// Clean up test rows after the test completes.
	t.Cleanup(func() {
		_ = store.WithUserTx(ctx, userA, func(ctx context.Context, tx pgx.Tx) error {
			_, _ = tx.Exec(ctx, `DELETE FROM vault_items WHERE secret_name = 'rls-test-secret'`)
			return nil
		})
		_ = store.WithUserTx(ctx, "", func(ctx context.Context, tx pgx.Tx) error {
			_, _ = tx.Exec(ctx, `DELETE FROM users WHERE id::text IN ($1, $2)`, userA, userB)
			return nil
		})
	})

	// 1. Insert a secret as userA.
	err = store.WithUserTx(ctx, userA, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO vault_items (owner_id, secret_name, ciphertext, nonce)
			 VALUES ($1::uuid, 'rls-test-secret', '\xdeadbeef', '\x0102030405060708090a0b0c')`,
			userA,
		)
		return err
	})
	if err != nil {
		t.Fatalf("insert as userA failed: %v", err)
	}

	// 2. Verify userB sees 0 rows.
	var countForB int
	err = store.WithUserTx(ctx, userB, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM vault_items`).Scan(&countForB)
	})
	if err != nil {
		t.Fatalf("query as userB failed: %v", err)
	}
	if countForB != 0 {
		t.Fatalf("expected userB to see 0 rows, got %d", countForB)
	}

	// 3. Verify unset user ID fails closed with 0 rows.
	var countUnset int
	err = store.WithUserTx(ctx, "", func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM vault_items`).Scan(&countUnset)
	})
	if err != nil {
		t.Fatalf("query with unset user failed: %v", err)
	}
	if countUnset != 0 {
		t.Fatalf("expected unset user context to see 0 rows, got %d", countUnset)
	}
}