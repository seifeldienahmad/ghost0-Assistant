ALTER TABLE tool_execution_records
    ADD COLUMN audit_metadata_json TEXT NOT NULL DEFAULT '{}';
