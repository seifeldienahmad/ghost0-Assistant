ALTER TABLE memories ADD COLUMN customer_id TEXT;
ALTER TABLE memories ADD COLUMN engagement_id TEXT;
ALTER TABLE memories ADD COLUMN updated_by TEXT;

CREATE TABLE IF NOT EXISTS memory_versions (
    memory_id TEXT NOT NULL,
    content_version INTEGER NOT NULL,
    previous_status TEXT,
    new_status TEXT NOT NULL,
    previous_payload_json TEXT,
    new_payload_json TEXT NOT NULL,
    previous_context_json TEXT,
    new_context_json TEXT NOT NULL,
    change_reason TEXT,
    changed_by TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY(memory_id, content_version),
    FOREIGN KEY(memory_id) REFERENCES memories(memory_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_memory_versions_memory
    ON memory_versions(memory_id, content_version);
CREATE INDEX IF NOT EXISTS idx_memories_engagement
    ON memories(customer_id, engagement_id, status);

UPDATE memories
SET customer_id = json_extract(applicable_context_json, '$.customer_id'),
    engagement_id = json_extract(applicable_context_json, '$.engagement_id')
WHERE customer_id IS NULL AND engagement_id IS NULL;

UPDATE memories
SET status = 'rejected',
    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE (customer_id IS NULL OR engagement_id IS NULL)
  AND NOT (
      json_extract(applicable_context_json, '$.customer_id') IS NOT NULL
      AND json_extract(applicable_context_json, '$.engagement_id') IS NOT NULL
  );
