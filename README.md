# Secure Vault

Zero-trust encrypted secrets vault and tamper-evident audit backend built in Go (`net/http`, `pgx/v5`) with PostgreSQL 17, designed for local Docker development and production deployment on Neon and Vercel.

## Security Architecture

- **Database Security & RLS**: Queries execute under a restricted `data` role (`NOBYPASSRLS`) with transaction-scoped Row-Level Security via `set_config('app.current_user_id', $1, true)` (`is_local = true`) so pooled connections cannot leak tenant state.
- **Cryptography**: Uses Argon2id for password verification and KDF salts, domain-separated HKDF for AES-256-GCM encryption keys, fresh nonces per encryption, and Additional Authenticated Data (AAD) binding metadata.
- **Append-Only Audit Trail**: Records are hash-chained in `audit_logs` (`entry_hash = SHA256(prev_hash || payload)` over canonical compacted JSON) and protected by `REVOKE UPDATE, DELETE` plus a `BEFORE UPDATE OR DELETE` trigger (`trg_audit_logs_immutable`).
- **Authentication & Middleware**: Bearer token management (`TokenManager`), `RequireAuth` route protection, and status-capturing request logging middleware.

## API Endpoints

- `POST /auth/register` — Register a user account and receive a bearer session token.
- `POST /auth/login` — Authenticate an existing user and receive a bearer session token.
- `POST /vault/items` — Encrypt and store a vault secret (`secret_name`, `plaintext`).
- `GET /vault/items` — List vault items belonging to the authenticated user.
- `GET /vault/items/{id}` — Decrypt and fetch a single item (`404` if not owned by the caller).
- `GET /audit/verify` — Verify the integrity of the SHA-256 hash-chained audit log.

## Infrastructure

- **Vercel**: Cloud hosting for the Go HTTP API.
- **Neon**: Managed serverless PostgreSQL 17 database.

## Configuration

Set these environment variables in your local `.env` (not committed) and hosting environment:

- `DATABASE_URL` — Neon pooled connection string using the `data` (`NOBYPASSRLS`) role with TLS (`sslmode=require` or `verify-full`).
- `SESSION_SIGNING_SECRET` — Signing secret for session tokens (16+ random bytes).
- `VAULT_MASTER_KEY` — Base64-encoded 32-byte master key.
- `PORT` / `HTTP_ADDR` — Optional bind address for `cmd/api/main.go`.

Keep `ADMIN_DATABASE_URL` out of production runtime environments.

## Verification

Run unit and integration tests sequentially with the race detector:

```bash
go test -p 1 -race ./...
```

## Smoke Test in PowerShell

```powershell
$BaseUrl = "https://<your-project>.vercel.app"
$Suffix  = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$EmailA  = "smoke-a-$Suffix@example.com"
$EmailB  = "smoke-b-$Suffix@example.com"
$Pass    = "SmokeTestPass!2026"

# 1. Confirm unauthenticated access returns 401
curl.exe -i "$BaseUrl/vault/items"

# 2. Register two users
$AuthA = Invoke-RestMethod -Uri "$BaseUrl/auth/register" -Method Post `
  -ContentType "application/json" `
  -Body (@{ email = $EmailA; password = $Pass } | ConvertTo-Json)

$AuthB = Invoke-RestMethod -Uri "$BaseUrl/auth/register" -Method Post `
  -ContentType "application/json" `
  -Body (@{ email = $EmailB; password = $Pass } | ConvertTo-Json)

# 3. Create a secret as User A and verify User B receives 404
$Created = Invoke-RestMethod -Uri "$BaseUrl/vault/items" -Method Post `
  -Headers @{ Authorization = "Bearer $($AuthA.token)" } `
  -ContentType "application/json" `
  -Body (@{ secret_name = "smoke-key"; plaintext = "top-secret-value" } | ConvertTo-Json)

try {
  Invoke-RestMethod -Uri "$BaseUrl/vault/items/$($Created.id)" -Method Get `
    -Headers @{ Authorization = "Bearer $($AuthB.token)" }
  throw "Expected 404"
} catch {
  "Cross-user status: " + $_.Exception.Response.StatusCode.Value__
}

# 4. Verify the hash-chained audit log
Invoke-RestMethod -Uri "$BaseUrl/audit/verify" -Method Get `
  -Headers @{ Authorization = "Bearer $($AuthA.token)" } | ConvertTo-Json
```
