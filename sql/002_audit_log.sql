CREATE TABLE IF NOT EXISTS audit_logs (
    seq BIGSERIAL PRIMARY KEY,
    actor_id UUID REFERENCES users(id) ON DELETE RESTRICT,
    event_type TEXT NOT NULL,
    target_id UUID,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash BYTEA NOT NULL,
    entry_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT audit_prev_hash_len CHECK (octet_length(prev_hash) = 32),
    CONSTRAINT audit_entry_hash_len CHECK (octet_length(entry_hash) = 32)
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created ON audit_logs (actor_id, created_at DESC);

REVOKE UPDATE, DELETE ON audit_logs FROM data;
GRANT SELECT, INSERT ON audit_logs TO data;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_seq_seq TO data;

CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only: % is forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_mutation();