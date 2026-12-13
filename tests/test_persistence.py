import sqlite3
from datetime import UTC, datetime

import pytest

from config import load_config
from core.interfaces import ProviderStreamEvent
from core.models import (
    Evidence,
    EvidenceCollection,
    Response,
    Role,
)
from core.models.message import Message
from persistence import PersistenceError
from persistence.sqlite_store import SQLiteStore
from runner.session import Session
from tools import (
    ExecutionAuditLog,
    ExecutionRecord,
    ExecutionStatus,
    PermissionDecision,
)


def test_database_initializes_migrations_foreign_keys_and_reopens(tmp_path):
    path = tmp_path / "ghost0.db"
    store = SQLiteStore(path)

    version = store._connection.execute(
        "SELECT MAX(version) FROM schema_migrations"
    ).fetchone()[0]
    assert version == 9
    assert store._connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    store.close()

    reopened = SQLiteStore(path)
    reopened.create_session("session-1")
    assert reopened.get_session("session-1")["status"] == "active"
    reopened.close()


def test_default_config_validates_sqlite_database_section():
    config = load_config()
    assert config.database.backend == "sqlite"
    assert config.database.sqlite.path == "data/ghost0.db"


def test_existing_database_is_migrated_without_losing_existing_rows(tmp_path):
    path = tmp_path / "existing.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE legacy_data(id INTEGER PRIMARY KEY, value TEXT)")
    connection.execute("INSERT INTO legacy_data(value) VALUES ('preserved')")
    connection.commit()
    connection.close()

    store = SQLiteStore(path)
    assert (
        store._connection.execute("SELECT value FROM legacy_data").fetchone()[0]
        == "preserved"
    )
    assert (
        store._connection.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[
            0
        ]
        == 9
    )
    store.close()


def test_foreign_keys_reject_orphan_messages(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")

    with pytest.raises(PersistenceError):
        store.persist_message(
            "missing-session",
            Message(role=Role.USER, content="orphan"),
        )

    store.close()


def test_transaction_rolls_back_failed_turn(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")
    store.create_session("session-1")

    with pytest.raises(PersistenceError), store.transaction():
        store.persist_turn(
            "missing-session",
            Message(role=Role.USER, content="user"),
            Message(role=Role.ASSISTANT, content="assistant"),
        )

    assert store.restore_conversation("session-1").messages == []
    store.close()


def test_session_persistence_restore_and_continue(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")

    class Pipeline:
        def run(self, conversation):
            return Response(f"reply:{conversation.messages[-1].content}")

    session = Session(Pipeline(), store=store)
    session.send("hello")

    restored = Session(Pipeline(), store=store, session_id=session.session_id)
    restored.send("again")

    conversation = store.restore_conversation(session.session_id)
    assert [message.content for message in conversation.messages] == [
        "hello",
        "reply:hello",
        "again",
        "reply:again",
    ]
    store.close()


def test_failed_sync_turn_does_not_commit_in_memory_or_database(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")

    class Pipeline:
        fail = False

        def run(self, conversation):
            if self.fail:
                raise RuntimeError("generation failed")
            return Response("ok")

    pipeline = Pipeline()
    session = Session(pipeline, store=store)
    session.send("committed")
    pipeline.fail = True

    with pytest.raises(RuntimeError, match="generation failed"):
        session.send("failed")

    conversation = store.restore_conversation(session.session_id)
    assert [message.content for message in conversation.messages] == [
        "committed",
        "ok",
    ]
    store.close()


def test_database_turn_failure_does_not_commit_in_memory(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")

    class Pipeline:
        def run(self, conversation):
            return Response("should not commit")

    class FailingStore:
        def __init__(self, inner):
            self.inner = inner

        def create_session(self, *args, **kwargs):
            return self.inner.create_session(*args, **kwargs)

        def get_session(self, *args, **kwargs):
            return self.inner.get_session(*args, **kwargs)

        def restore_conversation(self, *args, **kwargs):
            return self.inner.restore_conversation(*args, **kwargs)

        def transaction(self):
            class Rollback:
                def __enter__(self):
                    raise PersistenceError("database unavailable")

                def __exit__(self, exc_type, exc, tb):
                    return False

            return Rollback()

        def persist_turn(self, *args, **kwargs):
            raise PersistenceError("database unavailable")

        def persist_evidence(self, *args, **kwargs):
            pass

    inner = store
    failing = FailingStore(inner)
    session = Session(Pipeline(), store=failing)

    with pytest.raises(PersistenceError, match="database unavailable"):
        session.send("failed database turn")

    conversation = inner.restore_conversation(session.session_id)
    assert conversation.messages == []
    inner.close()


def test_stream_success_persists_one_complete_turn(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")

    class Pipeline:
        def stream(self, conversation):
            yield ProviderStreamEvent.text_delta("hello")
            yield ProviderStreamEvent.text_delta(" world")
            yield ProviderStreamEvent.completed()

    session = Session(Pipeline(), store=store)
    assert "".join(session.send_stream("say hello")) == "hello world"

    conversation = store.restore_conversation(session.session_id)
    assert [(message.role, message.content) for message in conversation.messages] == [
        (Role.USER, "say hello"),
        (Role.ASSISTANT, "hello world"),
    ]
    store.close()


def test_failed_and_incomplete_stream_do_not_persist_partial_output(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")

    class Pipeline:
        def stream(self, conversation):
            yield ProviderStreamEvent.text_delta("partial")
            raise RuntimeError("stream failed")

    session = Session(Pipeline(), store=store)
    stream = session.send_stream("hello")
    assert next(stream) == "partial"
    with pytest.raises(RuntimeError, match="stream failed"):
        next(stream)

    conversation = store.restore_conversation(session.session_id)
    assert conversation.messages == []
    store.close()


def test_evidence_and_audit_records_persist_separately(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")
    store.create_session("session-1")
    evidence = Evidence(
        evidence_id="evidence-1",
        content="public evidence",
        source="https://example.test",
        title="Example",
        evidence_type="web",
        provenance={"collector": "web"},
    )
    collection = EvidenceCollection([evidence])

    store.persist_evidence("session-1", collection)
    record = ExecutionRecord(
        execution_id="execution-1",
        session_id="session-1",
        tool_name="mock.inspect",
        action="inspect",
        target="host-a",
        scope_id="scope-1",
        status=ExecutionStatus.SUCCEEDED,
        permission_decision=PermissionDecision.AUTHORIZED,
        approval_reference=None,
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        output={"result": "sanitized"},
        error=None,
        provenance="registered-tool:mock.inspect",
        parameter_fingerprint="fingerprint",
        scope_targets=("host-a",),
        audit_metadata={
            "proposal": {"commands": [{"executable": "printf", "arguments": ["ok"]}]}
        },
    )
    store.persist_audit_record(record)

    assert store.get_audit_record("execution-1").output == {"result": "sanitized"}
    assert store.get_audit_record("execution-1").audit_metadata == record.audit_metadata
    rows = store._connection.execute(
        "SELECT evidence_id, source, title, content, provenance_json "
        "FROM evidence_records"
    ).fetchall()
    assert len(rows) == 1
    assert rows[0]["evidence_id"] == "evidence-1"
    assert "public evidence" in rows[0]["content"]
    store.close()


def test_audit_log_retains_memory_lookup_and_persists_updates(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")
    record = ExecutionRecord(
        execution_id="execution-2",
        session_id="session-2",
        tool_name="mock.inspect",
        action="inspect",
        target="host-a",
        scope_id="scope-1",
        status=ExecutionStatus.RUNNING,
        permission_decision=PermissionDecision.AUTHORIZED,
        approval_reference=None,
        started_at=datetime.now(UTC),
        completed_at=None,
        output=None,
        error=None,
        provenance="registered-tool:mock.inspect",
        parameter_fingerprint="fingerprint",
        scope_targets=("host-a",),
    )
    audit = ExecutionAuditLog(store)
    audit.append(record)
    updated = audit.update(
        "execution-2",
        status=ExecutionStatus.SUCCEEDED,
        completed_at=datetime.now(UTC),
        output={"result": "ok"},
    )

    assert audit.get("execution-2") == updated
    persisted = store.get_audit_record("execution-2")
    assert persisted.status is ExecutionStatus.SUCCEEDED
    assert persisted.output == {"result": "ok"}
    store.close()


def test_stored_audit_metadata_is_revalidated_when_read(tmp_path):
    store = SQLiteStore(tmp_path / "ghost0.db")
    record = ExecutionRecord(
        execution_id="execution-invalid-metadata",
        session_id=None,
        tool_name="mock.inspect",
        action="inspect",
        target=None,
        scope_id=None,
        status=ExecutionStatus.SUCCEEDED,
        permission_decision=PermissionDecision.AUTHORIZED,
        approval_reference=None,
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        output=None,
        error=None,
        provenance="registered-tool:mock.inspect",
        parameter_fingerprint="fingerprint",
    )
    store.persist_audit_record(record)
    store._connection.execute(
        "UPDATE tool_execution_records SET audit_metadata_json=? WHERE execution_id=?",
        ('{"api_key":"do-not-store"}', record.execution_id),
    )

    with pytest.raises(PersistenceError, match="Stored audit metadata"):
        store.get_audit_record(record.execution_id)
    store._connection.execute(
        "UPDATE tool_execution_records SET audit_metadata_json=? WHERE execution_id=?",
        ('{"payload":"' + ("x" * 140_000) + '"}', record.execution_id),
    )
    with pytest.raises(PersistenceError, match="Stored audit metadata"):
        store.get_audit_record(record.execution_id)
    store.close()
