ALTER TABLE approval_grants ADD COLUMN tool_name TEXT;
ALTER TABLE approval_grants ADD COLUMN action TEXT;
ALTER TABLE approval_grants ADD COLUMN target TEXT;
ALTER TABLE approval_grants ADD COLUMN revoked_at TEXT;

CREATE INDEX IF NOT EXISTS idx_approval_grants_active
    ON approval_grants(grant_id, session_id, status, expires_at);
