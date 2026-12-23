package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ductuanxt2/project/internal/audit"
	"github.com/ductuanxt2/project/internal/auth"
	"github.com/ductuanxt2/project/internal/vault"
)

type TxRunner interface {
	WithUserTx(ctx context.Context, userID string, fn func(ctx context.Context, tx pgx.Tx) error) error
}

type Server struct {
	store      TxRunner
	tokens     *TokenManager
	masterKey  []byte // 32 bytes from VAULT_MASTER_KEY
	now        func() time.Time
}

func NewServer(store TxRunner, tokens *TokenManager, masterKey []byte) *Server {
	return &Server{
		store:     store,
		tokens:    tokens,
		masterKey: masterKey,
		now:       time.Now,
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(rec, r)
		log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start))
	})
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/register", s.handleRegister)
	mux.HandleFunc("POST /auth/login", s.handleLogin)

	authed := http.NewServeMux()
	authed.HandleFunc("POST /vault/items", s.handleCreateItem)
	authed.HandleFunc("GET /vault/items", s.handleListItems)
	authed.HandleFunc("GET /vault/items/{id}", s.handleGetItem)
	authed.HandleFunc("DELETE /vault/items/{id}", s.handleDeleteItem)
	authed.HandleFunc("GET /audit/verify", s.handleVerifyAudit)

	mux.Handle("/vault/", RequireAuth(s.tokens, s.now)(authed))
	mux.Handle("/audit/", RequireAuth(s.tokens, s.now)(authed))
	return loggingMiddleware(mux)
}

type authRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req authRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || len(req.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email and password (min 8 chars) required"})
		return
	}

	hash, err := auth.HashPassword(req.Password, auth.DefaultArgon2Params)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to hash password"})
		return
	}
	kdfSalt, err := auth.RandomBytes(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate salt"})
		return
	}

	var userID string
	err = s.store.WithUserTx(r.Context(), "", func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO users (email, auth_hash, kdf_salt)
			VALUES ($1, $2, $3)
			RETURNING id::text
		`, email, hash, kdfSalt).Scan(&userID); err != nil {
			return err
		}
		_, err := audit.AppendTx(ctx, tx, audit.AppendInput{
			ActorID:   &userID,
			EventType: "auth.register",
			TargetID:  &userID,
		})
		return err
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "email already registered"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "registration failed"})
		return
	}

	token, err := s.tokens.Issue(userID, s.now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue token"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"user_id": userID, "token": token})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req authRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))

	var userID, authHash string
	err := s.store.WithUserTx(r.Context(), "", func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::text, auth_hash FROM users WHERE email = $1
		`, email).Scan(&userID, &authHash)
	})
	if err != nil {
		s.recordAuthFailure(r.Context(), email)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}

	ok, err := auth.VerifyPassword(req.Password, authHash)
	if err != nil || !ok {
		s.recordAuthFailure(r.Context(), email)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}

	_ = s.store.WithUserTx(r.Context(), userID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := audit.AppendTx(ctx, tx, audit.AppendInput{
			ActorID:   &userID,
			EventType: "auth.login.success",
			TargetID:  &userID,
		})
		return err
	})

	token, err := s.tokens.Issue(userID, s.now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue token"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"user_id": userID, "token": token})
}

func (s *Server) recordAuthFailure(ctx context.Context, email string) {
	_ = s.store.WithUserTx(ctx, "", func(ctx context.Context, tx pgx.Tx) error {
		_, err := audit.AppendTx(ctx, tx, audit.AppendInput{
			EventType: "auth.login.failure",
			Details:   map[string]string{"email": email},
		})
		return err
	})
}

type createItemRequest struct {
	SecretName string `json:"secret_name"`
	Plaintext  string `json:"plaintext"`
}

func (s *Server) handleCreateItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	var req createItemRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if strings.TrimSpace(req.SecretName) == "" || req.Plaintext == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret_name and plaintext required"})
		return
	}

	var itemID string
	err := s.store.WithUserTx(r.Context(), userID, func(ctx context.Context, tx pgx.Tx) error {
		var kdfSalt []byte
		if err := tx.QueryRow(ctx, `SELECT kdf_salt FROM users WHERE id = $1::uuid`, userID).Scan(&kdfSalt); err != nil {
			return err
		}
		key, err := vault.DeriveKey(s.masterKey, kdfSalt, "vault-item-aes256gcm")
		if err != nil {
			return err
		}
		aad := vault.BuildAAD(userID, req.SecretName)
		ciphertext, nonce, err := vault.EncryptGCM(key, []byte(req.Plaintext), aad)
		if err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `
			INSERT INTO vault_items (owner_id, secret_name, ciphertext, nonce)
			VALUES ($1::uuid, $2, $3, $4)
			RETURNING id::text
		`, userID, req.SecretName, ciphertext, nonce).Scan(&itemID); err != nil {
			return err
		}

		_, err = audit.AppendTx(ctx, tx, audit.AppendInput{
			ActorID:   &userID,
			EventType: "vault.item.create",
			TargetID:  &itemID,
			Details:   map[string]string{"secret_name": req.SecretName},
		})
		return err
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store secret"})
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"id": itemID, "secret_name": req.SecretName})
}

func (s *Server) handleListItems(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	type summary struct {
		ID         string `json:"id"`
		SecretName string `json:"secret_name"`
	}
	items := make([]summary, 0)

	err := s.store.WithUserTx(r.Context(), userID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, secret_name FROM vault_items ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it summary
			if err := rows.Scan(&it.ID, &it.SecretName); err != nil {
				return err
			}
			items = append(items, it)
		}
		return rows.Err()
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list secrets"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleGetItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	itemID := r.PathValue("id")

	var secretName string
	var ciphertext, nonce, kdfSalt []byte

	err := s.store.WithUserTx(r.Context(), userID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT kdf_salt FROM users WHERE id = $1::uuid`, userID).Scan(&kdfSalt); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			SELECT secret_name, ciphertext, nonce
			FROM vault_items
			WHERE id = $1::uuid
		`, itemID).Scan(&secretName, &ciphertext, &nonce)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read secret"})
		return
	}

	key, err := vault.DeriveKey(s.masterKey, kdfSalt, "vault-item-aes256gcm")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "key derivation failed"})
		return
	}
	plaintext, err := vault.DecryptGCM(key, nonce, ciphertext, vault.BuildAAD(userID, secretName))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "decrypt failed"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"id":          itemID,
		"secret_name": secretName,
		"plaintext":   string(plaintext),
	})
}

func (s *Server) handleDeleteItem(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	itemID := r.PathValue("id")

	var deleted int64
	err := s.store.WithUserTx(r.Context(), userID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM vault_items WHERE id = $1::uuid`, itemID)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected()
		if deleted == 0 {
			return pgx.ErrNoRows
		}
		_, err = audit.AppendTx(ctx, tx, audit.AppendInput{
			ActorID:   &userID,
			EventType: "vault.item.delete",
			TargetID:  &itemID,
		})
		return err
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete secret"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"deleted": itemID})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	var entries []audit.Entry
	err := s.store.WithUserTx(r.Context(), "", func(ctx context.Context, tx pgx.Tx) error {
		var err error
		entries, err = audit.ListEntries(ctx, tx)
		return err
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read audit log"})
		return
	}
	if err := audit.VerifyChain(entries); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "entries": len(entries)})
}

func DecodeMasterKey(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != vault.KeySize {
		return nil, errors.New("VAULT_MASTER_KEY must be base64-encoded 32 bytes")
	}
	return raw, nil
}