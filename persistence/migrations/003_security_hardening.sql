CREATE TABLE IF NOT EXISTS pending_approvals (
    approval_id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL,
    session_id TEXT,
    tool_name TEXT NOT NULL,
    action TEXT,
    target TEXT,
    scope_id TEXT,
    operation_fingerprint TEXT NOT NULL,
    arguments_digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    consumed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_pending_approvals_session_status
    ON pending_approvals(session_id, status, expires_at);

CREATE TABLE IF NOT EXISTS approval_grants (
    grant_id TEXT PRIMARY KEY,
    approval_id TEXT NOT NULL,
    session_id TEXT,
    operation_fingerprint TEXT NOT NULL,
    scope_id TEXT,
    arguments_digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    FOREIGN KEY(approval_id) REFERENCES pending_approvals(approval_id)
);

CREATE INDEX IF NOT EXISTS idx_approval_grants_lookup
    ON approval_grants(session_id, operation_fingerprint, status, expires_at);

ALTER TABLE memories ADD COLUMN content_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE memories ADD COLUMN content_digest TEXT;
