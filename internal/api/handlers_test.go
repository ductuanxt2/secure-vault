package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	//"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ductuanxt2/project/internal/db"
)

func testMasterKeyB64() string {
	key := bytes.Repeat([]byte{0x7a}, 32)
	return base64.StdEncoding.EncodeToString(key)
}

func doJSONRequest(
	t *testing.T,
	handler http.Handler,
	method string,
	path string,
	token string,
	body any,
) *httptest.ResponseRecorder {
	t.Helper()

	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request body: %v", err)
		}
	}

	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestHandlersAuthRLSAndAuditChain(t *testing.T) {
	appDSN := "postgres://data:1234@localhost:5432/vault_db?sslmode=disable"	//os.Getenv("DATABASE_URL")
	adminDSN := "postgres://admin:1234@localhost:5432/vault_db?sslmode=disable"	//os.Getenv("ADMIN_DATABASE_URL")
	if appDSN == "" || adminDSN == "" {
		t.Skip("DATABASE_URL and ADMIN_DATABASE_URL must be set for API integration test")
	}

	ctx := context.Background()
	store, err := db.NewStore(ctx, appDSN)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	adminPool, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin pool: %v", err)
	}
	defer adminPool.Close()

	masterKey, err := DecodeMasterKey(testMasterKeyB64())
	if err != nil {
		t.Fatalf("DecodeMasterKey failed: %v", err)
	}

	tokens, err := NewTokenManager("test-session-signing-secret-1234", time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	srv := NewServer(store, tokens, masterKey)
	handler := srv.Routes()

	suffix := time.Now().UTC().UnixNano()
	emailA := fmt.Sprintf("user-a-%d@example.com", suffix)
	emailB := fmt.Sprintf("user-b-%d@example.com", suffix)
	password := "CorrectHorseBatteryStaple!"

	var createdIDs []string
	var userIDs []string
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = adminPool.Exec(ctx, "DELETE FROM vault_items WHERE id = $1::uuid", id)
		}
		_, _ = adminPool.Exec(ctx, "ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_immutable")
		for _, uid := range userIDs {
			_, _ = adminPool.Exec(ctx, "DELETE FROM audit_logs WHERE actor_id = $1::uuid", uid)
		}
		_, _ = adminPool.Exec(ctx, "ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_immutable")
		for _, uid := range userIDs {
			_, _ = adminPool.Exec(ctx, "DELETE FROM users WHERE id = $1::uuid", uid)
		}
	})

	// 1. Unauthenticated requests must be rejected with 401.
	unauthRec := doJSONRequest(t, handler, http.MethodGet, "/vault/items", "", nil)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", unauthRec.Code)
	}

	badTokenRec := doJSONRequest(t, handler, http.MethodGet, "/vault/items", "not.a.valid.token", nil)
	if badTokenRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid token, got %d", badTokenRec.Code)
	}

	// 2. Register User A and User B.
	regA := doJSONRequest(t, handler, http.MethodPost, "/auth/register", "", map[string]string{
		"email":    emailA,
		"password": password,
	})
	if regA.Code != http.StatusCreated {
		t.Fatalf("register user A failed (%d): %s", regA.Code, regA.Body.String())
	}
	var authA struct {
		UserID string `json:"user_id"`
		Token  string `json:"token"`
	}
	_ = json.Unmarshal(regA.Body.Bytes(), &authA)
	userIDs = append(userIDs, authA.UserID)

	regB := doJSONRequest(t, handler, http.MethodPost, "/auth/register", "", map[string]string{
		"email":    emailB,
		"password": password,
	})
	if regB.Code != http.StatusCreated {
		t.Fatalf("register user B failed (%d): %s", regB.Code, regB.Body.String())
	}
	var authB struct {
		UserID string `json:"user_id"`
		Token  string `json:"token"`
	}
	_ = json.Unmarshal(regB.Body.Bytes(), &authB)
	userIDs = append(userIDs, authB.UserID)

	// 3. Failed login returns 401 and records auth.login.failure.
	badLogin := doJSONRequest(t, handler, http.MethodPost, "/auth/login", "", map[string]string{
		"email":    emailA,
		"password": "WrongPassword!",
	})
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", badLogin.Code)
	}

	// 4. User A creates a secret.
	createRec := doJSONRequest(t, handler, http.MethodPost, "/vault/items", authA.Token, map[string]string{
		"secret_name": "prod-db-url",
		"plaintext":   "postgres://secret-host:5432/app",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create secret failed (%d): %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	createdIDs = append(createdIDs, created.ID)

	// 5. User B cannot read or delete User A's secret (RLS hides it -> 404).
	getByB := doJSONRequest(t, handler, http.MethodGet, "/vault/items/"+created.ID, authB.Token, nil)
	if getByB.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when user B reads user A secret, got %d", getByB.Code)
	}

	delByB := doJSONRequest(t, handler, http.MethodDelete, "/vault/items/"+created.ID, authB.Token, nil)
	if delByB.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when user B deletes user A secret, got %d", delByB.Code)
	}

	// 6. User A can read and delete their own secret.
	getByA := doJSONRequest(t, handler, http.MethodGet, "/vault/items/"+created.ID, authA.Token, nil)
	if getByA.Code != http.StatusOK {
		t.Fatalf("expected 200 when user A reads own secret, got %d", getByA.Code)
	}

	delByA := doJSONRequest(t, handler, http.MethodDelete, "/vault/items/"+created.ID, authA.Token, nil)
	if delByA.Code != http.StatusOK {
		t.Fatalf("expected 200 when user A deletes own secret, got %d", delByA.Code)
	}

	// 7. Audit chain verifies cleanly after auth + mutation events.
	verifyRec := doJSONRequest(t, handler, http.MethodGet, "/audit/verify", authA.Token, nil)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("audit verify failed (%d): %s", verifyRec.Code, verifyRec.Body.String())
	}
	var verifyResp struct {
		Valid   bool `json:"valid"`
		Entries int  `json:"entries"`
	}
	_ = json.Unmarshal(verifyRec.Body.Bytes(), &verifyResp)
	if !verifyResp.Valid || verifyResp.Entries < 4 {
		t.Fatalf("expected valid audit chain with >= 4 entries, got %+v", verifyResp)
	}
}