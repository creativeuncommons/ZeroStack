-- Least-privilege runtime role & pre-created schema for ZeroStack gateway.
-- Executed automatically by official postgres:16-alpine on fresh volume initialization.
-- Tables are owned by the admin/migration role (`POSTGRES_USER`); the runtime role (`zerostack_app`)
-- receives DML-only privileges and CANNOT CREATE, ALTER, or DROP tables in `public`.

\getenv app_user ZEROSTACK_APP_USER
\getenv app_password ZEROSTACK_APP_PASSWORD
\getenv app_db POSTGRES_DB

SELECT format(
  'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
  :'app_user',
  :'app_password'
)
WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = :'app_user')
\gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'app_db', :'app_user') \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app_user";

-- Pre-create BudgetLedgerV2 tables (matching PostgresBudgetBackend default prefix `zs_budget_`).
CREATE TABLE IF NOT EXISTS zs_budget_scopes (
  scope_type TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  limit_micro_usd BIGINT NOT NULL CHECK (limit_micro_usd >= 0),
  committed_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (committed_micro_usd >= 0),
  reserved_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
  breaker_tripped BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (scope_type, scope_id)
);

CREATE TABLE IF NOT EXISTS zs_budget_reservations (
  reservation_id TEXT PRIMARY KEY,
  idempotency_key TEXT UNIQUE,
  state TEXT NOT NULL,
  reserved_micro_usd BIGINT NOT NULL CHECK (reserved_micro_usd >= 0),
  actual_micro_usd BIGINT,
  released_micro_usd BIGINT NOT NULL DEFAULT 0,
  overrun BOOLEAN NOT NULL DEFAULT FALSE,
  breaker_tripped BOOLEAN NOT NULL DEFAULT FALSE,
  scopes_json TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  settled_at_ms BIGINT,
  audit_intent_sha256 TEXT,
  reconciliation_note TEXT
);

CREATE TABLE IF NOT EXISTS zs_budget_nonces (
  nonce TEXT PRIMARY KEY,
  reservation_id TEXT,
  consumed_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS zs_budget_audit_intents (
  intent_id TEXT PRIMARY KEY,
  reservation_id TEXT NOT NULL,
  intent_sha256 TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL
);

-- Pre-create AuditOutboxV2 tables (matching shared `zs_budget_` prefix).
CREATE TABLE IF NOT EXISTS zs_budget_audit_chain_events (
  seq_no BIGINT PRIMARY KEY,
  event_id TEXT UNIQUE NOT NULL,
  tenant_id TEXT NOT NULL,
  event_class TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_principal TEXT NOT NULL,
  occurred_at_ms BIGINT NOT NULL,
  salted_payload_digest TEXT NOT NULL,
  tombstone_target_event_id TEXT,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  export_state TEXT NOT NULL DEFAULT 'PENDING',
  export_attempts BIGINT NOT NULL DEFAULT 0,
  next_attempt_at_ms BIGINT NOT NULL DEFAULT 0,
  claim_token TEXT,
  claim_expires_at_ms BIGINT NOT NULL DEFAULT 0,
  last_export_error TEXT
);

CREATE TABLE IF NOT EXISTS zs_budget_audit_erasable_payloads (
  event_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  salt_b64 TEXT NOT NULL,
  payload_blob TEXT NOT NULL,
  is_byok_encrypted BIGINT NOT NULL DEFAULT 0,
  erased_at_ms BIGINT
);

CREATE INDEX IF NOT EXISTS idx_zs_budget_audit_chain_events_export
  ON zs_budget_audit_chain_events (export_state, next_attempt_at_ms, claim_expires_at_ms);

GRANT SELECT, INSERT, UPDATE, DELETE ON
  zs_budget_scopes,
  zs_budget_reservations,
  zs_budget_nonces,
  zs_budget_audit_erasable_payloads
TO :"app_user";

-- Append-only audit tables: runtime role CANNOT DELETE or rewrite event/hash/intent columns.
REVOKE ALL ON zs_budget_audit_chain_events, zs_budget_audit_intents FROM :"app_user";
GRANT SELECT, INSERT ON zs_budget_audit_intents TO :"app_user";
GRANT SELECT, INSERT ON zs_budget_audit_chain_events TO :"app_user";
GRANT UPDATE (
  export_state,
  export_attempts,
  next_attempt_at_ms,
  claim_token,
  claim_expires_at_ms,
  last_export_error
) ON zs_budget_audit_chain_events TO :"app_user";
