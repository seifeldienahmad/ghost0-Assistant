ALTER TABLE evidence_records
ADD COLUMN status TEXT NOT NULL DEFAULT 'persisted';
