ALTER TABLE memory_versions ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE memory_feedback ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE pending_approvals ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE approval_grants ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown';
