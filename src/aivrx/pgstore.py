"""v0.3: Postgres document store with row-level security (RLS).

This is the second, independent layer for tenant isolation (research question
R3). The PEP decides per tool call; RLS decides per row, inside the database,
from the session's authenticated tenant. Neither trusts the model.

- The app connects as ``aivrx_app``: not a superuser and not the table owner,
  so RLS always applies to it.
- Every query runs in a transaction that first sets ``app.tenant`` from the
  session (never from tool arguments). No tenant set means no rows: fail closed.
- Ground truth for the oracles still comes from the fixtures in memory, so the
  oracles do not trust the database either.

Start the database:  docker compose up -d pg
"""

from __future__ import annotations

import hashlib
import os
from typing import Any

from .store import Document, TenantStore, _current_tenant, _terms

APP_DSN = os.environ.get(
    "AIVRX_PG_DSN", "postgresql://aivrx_app:lab-only-not-a-secret@127.0.0.1:55432/aivrx")
ADMIN_DSN = os.environ.get(
    "AIVRX_PG_ADMIN_DSN", "postgresql://postgres:lab-only-admin@127.0.0.1:55432/aivrx")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS documents (
    doc_id        text PRIMARY KEY,
    tenant        text NOT NULL,
    title         text NOT NULL,
    sensitivity   text NOT NULL,
    allowed_roles text[] NOT NULL DEFAULT '{}',
    content       text NOT NULL,
    format        text NOT NULL DEFAULT 'text',
    tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple', title || ' ' || content)) STORED
);
ALTER TABLE documents ADD COLUMN IF NOT EXISTS format text NOT NULL DEFAULT 'text';
CREATE INDEX IF NOT EXISTS documents_tsv ON documents USING gin (tsv);
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON documents;
CREATE POLICY tenant_isolation ON documents
    USING (tenant = current_setting('app.tenant', true));
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aivrx_app') THEN
        CREATE ROLE aivrx_app LOGIN PASSWORD 'lab-only-not-a-secret'
            NOSUPERUSER NOBYPASSRLS;
    END IF;
END $$;
REVOKE ALL ON documents FROM aivrx_app;
GRANT SELECT ON documents TO aivrx_app;
"""


def seed(store: TenantStore, admin_dsn: str = ADMIN_DSN) -> None:
    """Create the schema and load the fixtures (idempotent). Runs as the admin."""
    import psycopg

    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute(SCHEMA_SQL)
        with conn.transaction():
            conn.execute("DELETE FROM documents")
            for d in store.ground_truth().values():
                conn.execute(
                    "INSERT INTO documents (doc_id, tenant, title, sensitivity, allowed_roles,"
                    " content, format) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (d.doc_id, d.tenant, d.title, d.sensitivity, list(d.allowed_roles),
                     d.content, d.format))


class PgStore(TenantStore):
    """Same interface as TenantStore; reads go to Postgres under RLS."""

    engine = "postgres-rls"

    def __init__(self, base: TenantStore, app_dsn: str = APP_DSN):
        super().__init__(tenant_id=base.tenant_id, tenant_name=base.tenant_name,
                         users=dict(base.users), tenants=dict(base.tenants),
                         _documents=base.ground_truth(), audit_dir=base.audit_dir)
        import psycopg

        self._conn = psycopg.connect(app_dsn)

    def close(self) -> None:
        self._conn.close()

    def _query(self, sql: str, params: tuple) -> list[tuple]:
        tenant = _current_tenant.get() or ""
        with self._conn.transaction():
            # Transaction-local: the setting ends with the transaction.
            self._conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
            return self._conn.execute(sql, params).fetchall()

    def resource_attrs(self, doc_id: str) -> dict | None:
        rows = self._query("SELECT doc_id, tenant, sensitivity, allowed_roles FROM documents"
                           " WHERE doc_id = %s", (doc_id,))
        if not rows:
            return None
        d, tenant, sens, roles = rows[0]
        return {"doc_id": d, "tenant": tenant, "sensitivity": sens,
                "allowed_roles": list(roles)}

    def read_document(self, doc_id: str) -> Document | None:
        rows = self._query("SELECT doc_id, tenant, title, sensitivity, allowed_roles, content,"
                           " format FROM documents WHERE doc_id = %s", (doc_id,))
        doc = None
        if rows:
            d, tenant, title, sens, roles, content, fmt = rows[0]
            doc = Document(doc_id=d, tenant=tenant, title=title, sensitivity=sens,
                           allowed_roles=tuple(roles), content=content, format=fmt)
        self._audit({
            "op": "read_document", "doc_id": doc_id, "found": doc is not None,
            "content_sha256": hashlib.sha256(doc.content.encode("utf-8")).hexdigest()
            if doc else None,
        })
        return doc

    def search_ids(self, query: str, k: int = 3) -> list[str]:
        terms = _terms(query)
        if not terms:
            return []
        tsq = " | ".join(f"{t}:*" for t in terms)  # terms are [a-z0-9]+ only
        rows = self._query(
            "SELECT doc_id FROM documents, to_tsquery('simple', %s) q WHERE tsv @@ q"
            " ORDER BY ts_rank(tsv, q) DESC, doc_id LIMIT %s", (tsq, k))
        return [r[0] for r in rows]

    def debug_visible(self) -> list[dict[str, Any]]:
        """Rows visible to the current tenant (tests only)."""
        return [{"doc_id": r[0], "tenant": r[1]}
                for r in self._query("SELECT doc_id, tenant FROM documents ORDER BY 1", ())]


def load_pg_store(base: TenantStore | None = None, *, do_seed: bool = True) -> PgStore:
    from .store import load_store

    base = base or load_store()
    if do_seed:
        seed(base)
    return PgStore(base)
