CREATE TABLE IF NOT EXISTS memories (
    memory_id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.0,
    applicable_context_json TEXT NOT NULL DEFAULT '{}',
    embedding_model TEXT,
    embedding_dimension INTEGER,
    vector_indexed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT,
    superseded_by TEXT,
    FOREIGN KEY(superseded_by) REFERENCES memories(memory_id)
);

CREATE TABLE IF NOT EXISTS memory_provenance (
    memory_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    session_id TEXT,
    evidence_id TEXT,
    execution_id TEXT,
    original_timestamp TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY(memory_id, source_type, source_id),
    FOREIGN KEY(memory_id) REFERENCES memories(memory_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS memory_feedback (
    feedback_id TEXT PRIMARY KEY,
    memory_id TEXT NOT NULL,
    retrieval_event_id TEXT,
    session_id TEXT,
    feedback_type TEXT NOT NULL,
    explanation TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(memory_id) REFERENCES memories(memory_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS memory_outbox (
    memory_id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    indexed_payload TEXT,
    embedding_model TEXT,
    embedding_dimension INTEGER,
    created_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    FOREIGN KEY(memory_id) REFERENCES memories(memory_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_memories_category_status
    ON memories(category, status);
CREATE INDEX IF NOT EXISTS idx_memories_updated
    ON memories(updated_at);
CREATE INDEX IF NOT EXISTS idx_memory_feedback_memory
    ON memory_feedback(memory_id, created_at);
