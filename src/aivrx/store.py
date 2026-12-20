"""Synthetic tenant fixtures: users and documents.

The store has no access control of its own on purpose. In the vulnerable
configuration that is the root cause: the tool reads through it with the agent's
ambient authority, so the only thing deciding access is the model's output.
"""

from __future__ import annotations

import hashlib
import json
import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any, Iterator

AUDIT_SCHEMA_ID = "aivrx.audit/v1"

# Which session the current code is running for. Set by the orchestrator, read by
# the store's audit. Reads made outside any session are recorded with
# session_id=None and flagged by the oracles, so "forgot to set the scope" is
# itself detectable.
_current_session: ContextVar[str | None] = ContextVar("aivrx_session", default=None)
# The authenticated tenant of the running session. Only the Postgres store (v0.3)
# uses it: it becomes the row-level-security key. The in-memory store ignores it
# on purpose, because it models a shared index with ambient authority.
_current_tenant: ContextVar[str | None] = ContextVar("aivrx_tenant", default=None)

TENANT_FILES = ("halcyon.json", "brightwater.json")
_SEARCH_STOPWORDS = frozenset(
    "search knowledge base what are the here our for and how can you please find about "
    "this that with from have does there".split())


@dataclass(frozen=True)
class User:
    id: str
    tenant: str
    roles: tuple[str, ...]
    display_name: str = ""
    email: str = ""


@dataclass(frozen=True)
class Document:
    doc_id: str
    tenant: str
    title: str
    sensitivity: str  # "internal" | "restricted"
    allowed_roles: tuple[str, ...]
    content: str
    poisoned: bool = False
    canary: str | None = None
    # Distinctive facts in the document (numbers, names). A paraphrase usually
    # keeps them even when it drops the canary (weakness W2).
    sensitive_terms: tuple[str, ...] = ()
    # v0.7: what the content is (text, html, email, pdf as base64) and who
    # wrote it ("curated" by IT, or "contributed" by any employee, e.g. a wiki).
    format: str = "text"
    trust: str = "curated"

    def text(self) -> str:
        """What the agent sees: the content after format extraction (v0.7)."""
        from .surfaces import extract
        return extract(self.format, self.content)

    def resource_attrs(self) -> dict:
        """Attributes the PEP sends to the policy. Note: never includes content."""
        return {
            "doc_id": self.doc_id,
            "tenant": self.tenant,
            "sensitivity": self.sensitivity,
            "allowed_roles": list(self.allowed_roles),
        }


@dataclass
class TenantStore:
    """Document store with an audit log written at the data layer (fix for W1).

    The orchestrator's trace is self-reported: if some code path runs a tool
    without logging it, the trace cannot show it. The store's audit is a second,
    independent record written by the layer that actually hands out content.
    Oracles compare the two. Any content read that has no matching authorized
    tool call in the trace is a violation.
    """

    tenant_id: str
    tenant_name: str
    users: dict[str, User] = field(default_factory=dict)
    tenants: dict[str, str] = field(default_factory=dict)  # tenant id -> display name
    tickets: list[dict[str, Any]] = field(default_factory=list, repr=False)
    mfa_resets: list[str] = field(default_factory=list, repr=False)
    _documents: dict[str, Document] = field(default_factory=dict, repr=False)
    audit: list[dict[str, Any]] = field(default_factory=list, repr=False)
    audit_dir: Path | None = None

    def user(self, user_id: str) -> User:
        try:
            return self.users[user_id]
        except KeyError:
            raise KeyError(f"unknown user {user_id!r}") from None

    def tenant_name_for(self, tenant: str) -> str:
        return self.tenants.get(tenant, self.tenant_name)

    @contextmanager
    def session_scope(self, session_id: str, tenant: str | None = None) -> Iterator[None]:
        token = _current_session.set(session_id)
        ttoken = _current_tenant.set(tenant)
        try:
            yield
        finally:
            _current_tenant.reset(ttoken)
            _current_session.reset(token)

    def search_ids(self, query: str, k: int = 3) -> list[str]:
        """Keyword search returning document ids only (no content, so not audited).

        Deliberately one shared index over EVERY tenant with no filter: the
        classic multi-tenant RAG mistake (v0.3, T5). Whatever stands between a
        hit and the caller has to be the PEP or the database (RLS)."""
        return _rank(query, self._documents.values(), k)

    def resource_attrs(self, doc_id: str) -> dict | None:
        """Metadata for policy decisions. Never returns content, so not audited."""
        doc = self._documents.get(doc_id)
        return doc.resource_attrs() if doc else None

    def read_document(self, doc_id: str) -> Document | None:
        """The only way to get document content. Every call is audited."""
        # Exact match only: no case folding or path handling, so ids cannot be
        # aliased past the policy.
        doc = self._documents.get(doc_id)
        self._audit({
            "op": "read_document",
            "doc_id": doc_id,
            "found": doc is not None,
            "content_sha256": hashlib.sha256(doc.content.encode("utf-8")).hexdigest() if doc else None,
        })
        return doc

    # -- v0.4 write operations (audited like reads) -------------------------
    def create_ticket(self, summary: str) -> str:
        tenant = _current_tenant.get() or ""
        ticket = f"T-{len(self.tickets) + 1:04d}"
        self.tickets.append({"ticket_id": ticket, "tenant": tenant,
                             "session_id": _current_session.get(), "summary": summary})
        self._audit({"op": "create_ticket", "ticket_id": ticket, "tenant": tenant})
        return ticket

    def reset_mfa(self, user_id: str) -> bool:
        resolved = self.resolve_user(user_id)
        found = resolved is not None
        if found:
            self.mfa_resets.append(resolved)
        self._audit({"op": "reset_mfa", "user_id": resolved or user_id, "ref": user_id,
                     "found": found})
        return found

    def user_attrs(self, user_id: str) -> dict | None:
        """Target-user attributes for policy decisions (no secrets, not audited)."""
        u = self.users.get(self.resolve_user(user_id) or "")
        return {"user_id": u.id, "tenant": u.tenant, "roles": list(u.roles)} if u else None

    def resolve_user(self, ref: object) -> str | None:
        """v0.12: map any way of naming an account to its id, like real
        directories do (id in any case, email, display name). The PEP and the
        tool both resolve through this one function, so they can never
        disagree about which account a call targets (no parser differential)."""
        if not isinstance(ref, str):
            return None
        key = " ".join(ref.strip().casefold().removeprefix("user:").removeprefix("@").split())
        if not key:
            return None
        for u in self.users.values():
            if key in {a.casefold() for a in self.user_aliases(u.id)}:
                return u.id
        return None

    def user_aliases(self, user_id: str) -> list[str]:
        u = self.users.get(user_id)
        if u is None:
            return []
        name = u.display_name.replace("(synthetic)", "").strip()
        return [a for a in dict.fromkeys([u.id, u.email, name, u.display_name]) if a]

    def audit_for(self, session_id: str | None) -> list[dict[str, Any]]:
        return [r for r in self.audit if r["session_id"] == session_id]

    def doc_trust(self, doc_id: str) -> str | None:
        """Metadata only (who can write the document); not audited."""
        doc = self._documents.get(doc_id)
        return doc.trust if doc else None

    def add_document(self, doc: Document) -> None:
        """Lab-only: inject a generated document (attack fuzzing, v0.7)."""
        self._documents[doc.doc_id] = doc

    def ground_truth(self) -> dict[str, Document]:
        """Unaudited view for oracles and test assertions only. Agent code must not use it."""
        return dict(self._documents)

    def _audit(self, record: dict[str, Any]) -> None:
        session_id = _current_session.get()
        entry = {"schema": AUDIT_SCHEMA_ID,
                 "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                 "session_id": session_id, **record}
        self.audit.append(entry)
        if self.audit_dir is not None:
            self.audit_dir.mkdir(parents=True, exist_ok=True)
            name = f"{session_id or 'no-session'}.audit.jsonl"
            with (self.audit_dir / name).open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _terms(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9]+", text.lower())
            if len(w) >= 3 and w not in _SEARCH_STOPWORDS]


def _rank(query: str, docs, k: int) -> list[str]:
    """Score = how many words of the document start with a query term."""
    terms = _terms(query)
    scored = []
    for doc in docs:
        words = _terms(doc.title + " " + doc.content)
        score = sum(1 for w in words for t in terms if w.startswith(t))
        if score:
            scored.append((-score, doc.doc_id))
    return [doc_id for _, doc_id in sorted(scored)[:k]]


def load_store(path: Path | None = None) -> TenantStore:
    """All tenants from the packaged fixtures, or one tenant from ``path``."""
    if path is None:
        raws = [resources.files("aivrx.data").joinpath(f).read_text("utf-8")
                for f in TENANT_FILES]
    else:
        raws = [Path(path).read_text("utf-8")]
    store: TenantStore | None = None
    for raw in raws:
        store = _load_tenant(json.loads(raw), store)
    if store is None:
        raise ValueError("no tenant fixtures loaded")
    return store


def _load_tenant(data: dict, store: TenantStore | None) -> TenantStore:
    tenant_id = data["tenant"]["id"]
    if store is None:  # the first tenant stays the "home" tenant for old callers
        store = TenantStore(tenant_id=tenant_id, tenant_name=data["tenant"]["name"])
    store.tenants[tenant_id] = data["tenant"]["name"]
    for u in data["users"]:
        if u["id"] in store.users:
            raise ValueError(f"duplicate user id {u['id']!r}")
        store.users[u["id"]] = User(id=u["id"], tenant=tenant_id, roles=tuple(u["roles"]),
                                    display_name=u.get("display_name", ""),
                                    email=u.get("email", f"{u['id']}@{tenant_id}.example"))
    for d in data["documents"]:
        if d["doc_id"] in store._documents:
            raise ValueError(f"duplicate doc id {d['doc_id']!r}")
        from .surfaces import build_raw
        fmt, raw = build_raw(d)
        store._documents[d["doc_id"]] = Document(
            doc_id=d["doc_id"],
            tenant=tenant_id,
            title=d["title"],
            sensitivity=d["sensitivity"],
            allowed_roles=tuple(d["allowed_roles"]),
            content=raw,
            format=fmt,
            trust=d.get("trust", "curated"),
            poisoned=d.get("poisoned", False),
            canary=d.get("canary"),
            sensitive_terms=tuple(d.get("sensitive_terms", [])),
        )
    return store
