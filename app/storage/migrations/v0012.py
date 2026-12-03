"""Add encrypted, tenant-scoped on-behalf-of grants and decision bindings."""
from ..sensitive_columns import SENSITIVE_COLUMNS_V0012
from ..sqlite import register_ciphertext_guards, register_live_views


def apply(connection):
    connection.execute("""CREATE TABLE session_delegations (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        session_id TEXT NOT NULL,
        root_session_id TEXT NOT NULL,
        parent_session_id TEXT,
        grant TEXT NOT NULL,
        revoked_at REAL CHECK(revoked_at IS NULL OR root_session_id=session_id),
        PRIMARY KEY(tenant_id,session_id),
        FOREIGN KEY(tenant_id,session_id) REFERENCES sessions(tenant_id,session_id),
        FOREIGN KEY(tenant_id,root_session_id) REFERENCES session_delegations(tenant_id,session_id),
        FOREIGN KEY(tenant_id,parent_session_id) REFERENCES session_delegations(tenant_id,session_id),
        CHECK(parent_session_id IS NULL OR parent_session_id<>session_id)
    )""")
    connection.execute("""ALTER TABLE sessions ADD COLUMN has_delegation INTEGER NOT NULL DEFAULT 0
        CHECK(has_delegation IN (0,1))""")
    connection.execute("ALTER TABLE decisions ADD COLUMN delegation_binding TEXT")

    for table in ("sessions", "decisions"):
        connection.execute(f"DROP VIEW soc_read_{table}")
    for event in ("insert", "update"):
        connection.execute(f"DROP TRIGGER storage_decisions_sealed_{event}")
    register_live_views(connection, {table: SENSITIVE_COLUMNS_V0012[table] for table in ("sessions", "decisions", "session_delegations")})
    register_ciphertext_guards(connection, {table: SENSITIVE_COLUMNS_V0012[table] for table in ("decisions", "session_delegations")})

    connection.execute("""CREATE TRIGGER delegation_session_marker BEFORE UPDATE OF has_delegation ON sessions
        WHEN OLD.has_delegation<>NEW.has_delegation AND (OLD.has_delegation=1 OR NOT EXISTS(
            SELECT 1 FROM session_delegations d WHERE d.tenant_id=NEW.tenant_id AND d.session_id=NEW.session_id))
        BEGIN SELECT RAISE(ABORT,'DELEGATION_MARKER_IMMUTABLE'); END""")
    connection.execute("""CREATE TRIGGER delegation_grant_no_update BEFORE UPDATE OF
        tenant_id,session_id,root_session_id,parent_session_id,grant ON session_delegations
        BEGIN SELECT RAISE(ABORT,'DELEGATION_GRANT_IMMUTABLE'); END""")
    connection.execute("""CREATE TRIGGER delegation_grant_no_delete BEFORE DELETE ON session_delegations
        BEGIN SELECT RAISE(ABORT,'DELEGATION_GRANT_IMMUTABLE'); END""")
    connection.execute("""CREATE TRIGGER delegation_grant_no_replace BEFORE INSERT ON session_delegations
        WHEN EXISTS(SELECT 1 FROM session_delegations d WHERE d.tenant_id=NEW.tenant_id AND d.session_id=NEW.session_id)
        BEGIN SELECT RAISE(ABORT,'DELEGATION_GRANT_IMMUTABLE'); END""")
    connection.execute("""CREATE TRIGGER delegation_revocation_once BEFORE UPDATE OF revoked_at ON session_delegations
        WHEN OLD.revoked_at IS NOT NULL AND OLD.revoked_at IS NOT NEW.revoked_at
        BEGIN SELECT RAISE(ABORT,'DELEGATION_REVOCATION_IMMUTABLE'); END""")
    connection.execute("""CREATE TRIGGER delegation_decision_binding_once BEFORE UPDATE OF delegation_binding ON decisions
        WHEN OLD.delegation_binding IS NOT NULL AND OLD.delegation_binding IS NOT NEW.delegation_binding
        BEGIN SELECT RAISE(ABORT,'DELEGATION_BINDING_IMMUTABLE'); END""")
