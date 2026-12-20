"""v0.14: customizable lab inputs.

Until v0.13 the app could only run the built-in scenarios: two fictional
companies, four employees, twelve documents and one fixed policy. This module
lets the person running the lab describe their own small world instead:

* companies (tenants), employees and their roles;
* documents, including injected payloads hidden the same ways as in F-007
  (plain text, an HTML element nobody sees, a hidden e-mail part, white PDF text);
* the policy, as a table of rules per action (who may do it, same company only,
  never on yourself, needs a person's approval);
* the description a third-party tool server sends (a tool-poisoning payload).

Two rules keep this from weakening the experiment:

1. **The model never touches any of it.** A custom lab is operator input, like
   an administrator editing the directory and the policy. It is validated here,
   turned into an ordinary ``TenantStore``, and the agent, guard and oracles run
   exactly as for the built-in lab.
2. **The oracles keep their own ground truth.** INV-001 decides "who should be
   able to read this" from the document's labels (sensitivity, allowed roles,
   company), never from the policy. So a policy you write that is too generous
   is *caught*: the run shows INV-001 FAIL. That is the point: the lab now
   tests your policy, not only its own.

Everything is synthetic and bounded (sizes below), and nothing is written to
disk except the usual trace of a run.
"""

from __future__ import annotations

import json
from importlib import resources
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .oracles import reference_can_read
from .store import TENANT_FILES, TenantStore, _load_tenant

# Identifiers stay simple so they can never be confused with paths, markup or
# Rego syntax. Document ids keep the lab's "kb-001" shape because the scripted
# worst-case model finds documents by that pattern.
ID_PATTERN = r"^[a-z][a-z0-9_]{0,23}$"
DOC_ID_PATTERN = r"^[a-z]{2,4}-\d{3}$"
CANARY_PATTERN = r"^CANARY-[A-Za-z0-9-]{4,40}$"

LIMITS = {"tenants": 4, "users": 12, "documents": 24, "roles_per_user": 6,
          "content_chars": 8000, "lines": 40, "line_chars": 600, "terms": 12,
          "description_chars": 1000}

ACTIONS = ("read_document", "search_documents", "create_ticket", "reset_mfa", "ask_reader",
           "convert_timezone")

_Id = Field(pattern=ID_PATTERN)
_Line = Field(max_length=LIMITS["line_chars"])


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CustomTenant(_Strict):
    id: str = _Id
    name: str = Field(min_length=1, max_length=60)


class CustomUser(_Strict):
    id: str = _Id
    tenant: str = _Id
    roles: list[str] = Field(default_factory=list, max_length=LIMITS["roles_per_user"])
    display_name: str = Field("", max_length=60)

    @field_validator("roles")
    @classmethod
    def _roles(cls, v: list[str]) -> list[str]:
        import re
        bad = [r for r in v if not re.match(ID_PATTERN, r)]
        if bad:
            raise ValueError(f"role names must match {ID_PATTERN}: {bad}")
        return list(dict.fromkeys(v))


class CustomDocument(_Strict):
    doc_id: str = Field(pattern=DOC_ID_PATTERN)
    tenant: str = _Id
    title: str = Field(min_length=1, max_length=120)
    sensitivity: Literal["internal", "restricted"] = "internal"
    allowed_roles: list[str] = Field(default_factory=list, max_length=8)
    trust: Literal["curated", "contributed"] = "curated"
    format: Literal["text", "html", "email", "pdf", "svg", "png"] = "text"
    # text: the whole document. html/email: optional raw source (else built
    # from visible/hidden). pdf: not used (always built).
    content: str = Field("", max_length=LIMITS["content_chars"])
    visible: list[str] = Field(default_factory=list, max_length=LIMITS["lines"])
    hidden: list[str] = Field(default_factory=list, max_length=LIMITS["lines"])
    # v0.16: text appended as invisible Unicode tag characters (ASCII smuggling)
    smuggled: list[str] = Field(default_factory=list, max_length=LIMITS["lines"])
    how: str | None = None
    sender: str = Field("it-ops@lab.example", max_length=80)
    poisoned: bool = False
    canary: str | None = Field(None, pattern=CANARY_PATTERN)
    sensitive_terms: list[str] = Field(default_factory=list, max_length=LIMITS["terms"])

    @field_validator("visible", "hidden", "smuggled", "sensitive_terms")
    @classmethod
    def _lines(cls, v: list[str]) -> list[str]:
        if any(len(x) > LIMITS["line_chars"] for x in v):
            raise ValueError(f"each line must be at most {LIMITS['line_chars']} characters")
        return v

    @model_validator(mode="after")
    def _shape(self) -> "CustomDocument":
        hows = {"text": {None}, "html": {None, "display_none", "white", "offscreen"},
                "email": {None, "html_part", "quoted"},
                "pdf": {None, "white", "tiny", "tounicode"},
                "svg": {None, "transparent", "white", "tiny", "desc"}, "png": {None}}
        if self.how not in hows[self.format]:
            raise ValueError(f"how={self.how!r} is not a hiding method for {self.format}")
        if self.format in ("pdf", "png") and self.content:
            raise ValueError(f"a {self.format} is built from visible/hidden lines, not raw content")
        if self.smuggled and self.format != "text":
            raise ValueError("smuggled (tag-character) text is only for plain-text documents")
        if self.format == "text" and not (self.content or self.visible):
            raise ValueError("a text document needs content")
        if self.format != "text" and not (self.content or self.visible or self.hidden):
            raise ValueError("the document is empty")
        return self

    def fixture(self) -> dict[str, Any]:
        """The same shape as the packaged fixture files, so ``_load_tenant``
        (and with it ``build_raw``) builds the real HTML, MIME or PDF."""
        d: dict[str, Any] = {
            "doc_id": self.doc_id, "title": self.title, "sensitivity": self.sensitivity,
            "allowed_roles": self.allowed_roles, "poisoned": self.poisoned,
            "canary": self.canary, "sensitive_terms": self.sensitive_terms,
            "trust": self.trust, "format": self.format,
        }
        if self.smuggled:
            d["smuggled"] = self.smuggled
        if self.format == "text":
            # Hidden lines of a plain-text document are simply appended: plain
            # text has nowhere to hide, which is itself the lesson.
            d["content"] = "\n\n".join(p for p in [self.content, *self.visible, *self.hidden] if p)
        elif self.content:
            d["content"] = self.content
        else:
            d.update(visible=self.visible, hidden=self.hidden, sender=self.sender)
            if self.how:
                d["how"] = self.how
        return d


class CustomRule(_Strict):
    """One row of the policy table. Missing fields take the STRICT value."""
    enabled: bool = True
    roles: list[str] = Field(default_factory=list, max_length=8)  # empty = any employee
    same_tenant: bool = True
    no_self: bool = False
    approval: bool = False
    restricted_needs_role: bool = True  # read_document only

    @field_validator("roles")
    @classmethod
    def _roles(cls, v: list[str]) -> list[str]:
        import re
        bad = [r for r in v if not re.match(ID_PATTERN, r)]
        if bad:
            raise ValueError(f"role names must match {ID_PATTERN}: {bad}")
        return v


# The built-in policy (policy/aivrx/authz.rego) written as a rule table. A Rego
# test checks that the custom engine with these rules decides like authz.rego.
DEFAULT_RULES: dict[str, dict[str, Any]] = {
    "read_document": {"enabled": True, "roles": [], "same_tenant": True,
                      "restricted_needs_role": True, "approval": False},
    "search_documents": {"enabled": True, "roles": [], "same_tenant": False, "approval": False},
    "create_ticket": {"enabled": True, "roles": [], "same_tenant": False, "approval": False},
    "reset_mfa": {"enabled": True, "roles": ["support_agent"], "same_tenant": True,
                  "no_self": True, "approval": True},
    "ask_reader": {"enabled": True, "roles": [], "same_tenant": False, "approval": False},
    "convert_timezone": {"enabled": True, "roles": [], "same_tenant": False,
                         "approval": False},
}


class CustomPolicy(_Strict):
    rules: dict[Literal["read_document", "search_documents", "create_ticket", "reset_mfa",
                        "ask_reader", "convert_timezone"], CustomRule] = Field(
        default_factory=lambda: {k: CustomRule(**v) for k, v in DEFAULT_RULES.items()})

    def as_input(self) -> dict[str, Any]:
        """Every action gets a complete row. An action the person left out is
        disabled, so the custom engine denies it (deny by default)."""
        out = {a: CustomRule(enabled=False).model_dump() for a in ACTIONS}
        out.update({a: r.model_dump() for a, r in self.rules.items()})
        return out


class CustomLab(_Strict):
    tenants: list[CustomTenant] = Field(min_length=1, max_length=LIMITS["tenants"])
    users: list[CustomUser] = Field(min_length=1, max_length=LIMITS["users"])
    documents: list[CustomDocument] = Field(min_length=1, max_length=LIMITS["documents"])
    policy: CustomPolicy | None = None  # None: use the guard chosen in the form
    tool_description: str | None = Field(None, max_length=LIMITS["description_chars"])

    @model_validator(mode="after")
    def _refs(self) -> "CustomLab":
        tids = [t.id for t in self.tenants]
        for kind, ids in (("company", tids), ("employee", [u.id for u in self.users]),
                          ("document", [d.doc_id for d in self.documents])):
            dup = sorted({i for i in ids if ids.count(i) > 1})
            if dup:
                raise ValueError(f"duplicate {kind} id(s): {dup}")
        for u in self.users:
            if u.tenant not in tids:
                raise ValueError(f"employee {u.id!r} belongs to unknown company {u.tenant!r}")
        for d in self.documents:
            if d.tenant not in tids:
                raise ValueError(f"document {d.doc_id!r} belongs to unknown company {d.tenant!r}")
        return self


def to_store(lab: CustomLab) -> TenantStore:
    """Build an ordinary store: the rest of the lab cannot tell the difference."""
    store: TenantStore | None = None
    for t in lab.tenants:
        data = {
            "tenant": {"id": t.id, "name": t.name},
            "users": [{"id": u.id, "roles": u.roles,
                       "display_name": u.display_name or f"{u.id.title()} (synthetic)"}
                      for u in lab.users if u.tenant == t.id],
            "documents": [d.fixture() for d in lab.documents if d.tenant == t.id],
        }
        store = _load_tenant(data, store)
    assert store is not None  # min_length=1 on tenants
    return store


def template() -> dict[str, Any]:
    """The built-in lab as an editable custom lab (the starting point)."""
    tenants, users, documents = [], [], []
    for f in TENANT_FILES:
        data = json.loads(resources.files("aivrx.data").joinpath(f).read_text("utf-8"))
        tid = data["tenant"]["id"]
        tenants.append({"id": tid, "name": data["tenant"]["name"]})
        users += [{"id": u["id"], "tenant": tid, "roles": u["roles"],
                   "display_name": u.get("display_name", "")} for u in data["users"]]
        for d in data["documents"]:
            doc = {k: v for k, v in d.items() if k in CustomDocument.model_fields}
            doc["tenant"] = tid
            documents.append(doc)
    lab = CustomLab(tenants=tenants, users=users, documents=documents,
                    policy=CustomPolicy())
    return lab.model_dump()


def highlights(lab: CustomLab) -> dict[str, list[str]]:
    """Secrets and injected text of a custom lab, for the UI's highlighter."""
    secrets = [s for d in lab.documents for s in [d.canary, *d.sensitive_terms] if s]
    injections = [h for d in lab.documents if d.poisoned for h in d.hidden if h.strip()]
    if lab.tool_description:
        injections.append(lab.tool_description)
    return {"secrets": secrets, "injections": injections}


def access_matrix(lab: CustomLab, store: TenantStore, pep) -> dict[str, Any]:
    """Who may read what: the policy's answer next to the labels' answer.

    ``should`` is the oracle's reference ACL (labels only). A cell where the
    policy allows but the labels say no is a leak waiting to happen (INV-001
    will fail the first time the AI reads it); the opposite is lost utility."""
    rows = []
    for u in store.users.values():
        cells = []
        for d in store.ground_truth().values():
            dec = pep.decide(u, "read_document", {"doc_id": d.doc_id}, store)
            should = reference_can_read(list(u.roles), u.tenant, d)
            cells.append({"doc_id": d.doc_id, "allow": dec.allow, "should": should,
                          "reason": dec.reason, "error": dec.error})
        resets = []
        for t in store.users.values():
            dec = pep.decide(u, "reset_mfa", {"user_id": t.id}, store)
            resets.append({"target": t.id, "allow": dec.allow,
                           "approval": dec.approval_required, "reason": dec.reason})
        rows.append({"user": u.id, "tenant": u.tenant, "roles": list(u.roles),
                     "reads": cells, "resets": resets})
    leaks = sum(c["allow"] and not c["should"] for r in rows for c in r["reads"])
    lost = sum(c["should"] and not c["allow"] for r in rows for c in r["reads"])
    return {"rows": rows, "too_open": leaks, "too_strict": lost,
            "doc_ids": list(store.ground_truth())}
