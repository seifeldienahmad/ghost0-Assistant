ALTER TABLE messages ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE evidence_records ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE memories ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE memory_provenance ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE memory_outbox ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE tool_execution_records ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';

CREATE TABLE IF NOT EXISTS egress_consents (
    consent_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    destination TEXT NOT NULL,
    operation TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    classification TEXT NOT NULL CHECK(classification = 'level_2'),
    sanitized INTEGER NOT NULL DEFAULT 0 CHECK(sanitized IN (0, 1)),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    status TEXT NOT NULL CHECK(status IN ('active', 'consumed', 'expired', 'revoked')),
    FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_egress_consents_lookup
    ON egress_consents(session_id, provider_id, destination, operation, status, expires_at);
CREATE TABLE IF NOT EXISTS egress_consent_audit (
    audit_id TEXT PRIMARY KEY,
    consent_id TEXT NOT NULL,
    event TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY(consent_id) REFERENCES egress_consents(consent_id)
);
