PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    position INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
    UNIQUE(session_id, position)
);

CREATE TABLE IF NOT EXISTS evidence_records (
    evidence_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    source TEXT NOT NULL,
    title TEXT,
    content TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
    UNIQUE(session_id, source, title, content)
);

CREATE TABLE IF NOT EXISTS tool_execution_records (
    execution_id TEXT PRIMARY KEY,
    session_id TEXT,
    tool_name TEXT NOT NULL,
    action TEXT,
    target TEXT,
    scope_id TEXT,
    status TEXT NOT NULL,
    permission_decision TEXT NOT NULL,
    approval_reference TEXT,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    output_json TEXT,
    error TEXT,
    provenance TEXT,
    parameter_fingerprint TEXT,
    scope_targets_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session_position
    ON messages(session_id, position);
CREATE INDEX IF NOT EXISTS idx_evidence_session_collected
    ON evidence_records(session_id, collected_at);
CREATE INDEX IF NOT EXISTS idx_tool_execution_session_started
    ON tool_execution_records(session_id, started_at);
