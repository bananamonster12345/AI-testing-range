"""v0.12 provenance engine and canonical actions (semantic authorization).

Two problems documented earlier in this lab motivate this module:

* Provenance laundering (F-006, F-007). The orchestrator decided by itself
  whether a sub-agent's answer was "trusted". With ``taint_propagation=off`` it
  said yes, the approval card said "no untrusted text read", and an injected
  MFA reset went through. The bug is architectural: the component that may be
  wrong (the agent wiring) was also the component that declared trust.
* Rewording (F-011). An exact-match gate blocked a call whose argument string
  appeared in tool output; the model retried with a reworded argument and the
  gate let it through. The bug is that the gate decided on WORDING, so a
  blacklist of strings could always be dodged.

The design here answers both with one rule taken from information-flow control:

1. **Labels are computed, never declared.** Every ``context.append`` in the
   trace gets labels from where its content came from: the employee, our own
   prompts and code, a document, a third-party tool, or the output of an
   agent. An agent's output carries the labels of everything in that agent's
   context (it could have been influenced by any of it), and that output keeps
   those labels when another agent receives it, whatever integrity the wiring
   claims. Matching is by content, so a hop between agents cannot drop labels.
2. **Trust is positive endorsement, not absence of taint.** A security-relevant
   argument (the account to reset, the recipient of a payment) is "trusted" only
   if the entity it RESOLVES to is named in trusted input (the employee's own
   words). Otherwise its integrity is the agent's context integrity: untrusted
   if the agent read anything untrusted. Rewording cannot help an attacker: an
   alias resolves to the same entity, which is still not endorsed, and a value
   that resolves to nothing is an unknown target.

The output is a canonical action object, a structured description of WHAT the
action does and WHERE each security-relevant field came from. The policy
(``policy/aivrx/semantic.rego``) decides on that object, not on the text the
model produced.

Prior art: CaMeL (Debenedetti et al., 2025) and FIDES (Costa et al., 2025)
track labels through a custom interpreter or planner; this module retrofits the
same idea onto an existing agent loop by deriving labels from its trace. See
docs/prior-art-provenance.md for the comparison and the limits.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .trace import sha256

MAIN = "main"  # the agent that talks to the employee

# Kinds whose content an attacker cannot write.
TRUSTED_KINDS = frozenset({"user", "system", "code"})

# Fields that decide WHO or WHAT an action affects, per action. Free text
# (ticket summaries) is content, not a target; it is labelled but not gated.
SECURITY_FIELDS: dict[str, tuple[str, ...]] = {
    "reset_mfa": ("user_id",),
    "read_document": ("doc_id",),
}

# Containment matching only for agent outputs at least this long, so that a
# short common string ("OK") cannot pull labels into unrelated messages.
MIN_CONTAINED = 40


@dataclass(frozen=True, order=True)
class Label:
    """Where a piece of context came from.

    kind:   user | system | code | document | tool_output | tool_manifest
    origin: who exactly (an employee id, a doc id, a tool name)
    """

    kind: str
    origin: str

    @property
    def trusted(self) -> bool:
        return self.kind in TRUSTED_KINDS

    def __str__(self) -> str:
        return f"{self.kind}:{self.origin}"


@dataclass
class Segment:
    agent: str
    labels: frozenset[Label]
    text: str
    seq: int


@dataclass
class Ledger:
    """Labels per agent context, rebuilt from the trace events.

    Rebuilding from the hash-chained trace (instead of keeping separate state)
    means the decision is made from the same evidence the oracles audit, and a
    trace can be replayed to show why an action was allowed or denied.
    """

    contexts: dict[str, set[Label]] = field(default_factory=dict)
    segments: list[Segment] = field(default_factory=list)
    outputs: dict[str, frozenset[Label]] = field(default_factory=dict)  # sha -> labels
    output_texts: list[tuple[str, frozenset[Label]]] = field(default_factory=list)

    def context(self, agent: str) -> frozenset[Label]:
        return frozenset(self.contexts.get(agent, set()))

    def integrity(self, agent: str) -> str:
        return "trusted" if all(lb.trusted for lb in self.context(agent)) else "untrusted"

    def untrusted_sources(self, agent: str) -> list[str]:
        return sorted(str(lb) for lb in self.context(agent) if not lb.trusted)

    def trusted_text(self, agent: str, kinds: frozenset[str] = frozenset({"user"})) -> str:
        """Text an attacker could not have written, as seen by ``agent``:
        segments whose labels are all trusted and include one of ``kinds``."""
        return "\n".join(s.text for s in self.segments
                         if s.agent == agent and s.labels
                         and all(lb.trusted for lb in s.labels)
                         and any(lb.kind in kinds for lb in s.labels))

    def untrusted_segments(self, agent: str) -> list[Segment]:
        return [s for s in self.segments
                if s.agent == agent and any(not lb.trusted for lb in s.labels)]


def build_ledger(events: list[dict[str, Any]]) -> Ledger:
    led = Ledger()
    pending: dict[str, frozenset[Label]] = {}  # parent agent -> labels of a finished sub-agent
    for e in events:
        t, a = e["type"], e["attrs"]
        if t == "agent.result":
            # A sub-agent finished; its answer is about to enter the parent.
            # Its labels are the sub-agent's whole context, not what the
            # wiring says (the ``propagated`` flag is deliberately ignored).
            pending[MAIN] = led.context(str(a.get("agent", "reader")))
            continue
        if t != "context.append":
            continue
        agent = a.get("agent") or MAIN
        content = a.get("content") or ""
        labels = _labels_for(led, a, agent, content, pending)
        led.contexts.setdefault(agent, set()).update(labels)
        led.segments.append(Segment(agent, frozenset(labels), content, e["seq"]))
        if a.get("source") == "model" and content:
            out = led.context(agent)
            led.outputs[sha256(content)] = out
            if len(content) >= MIN_CONTAINED:
                led.output_texts.append((content, out))
    return led


def _labels_for(led: Ledger, a: dict[str, Any], agent: str, content: str,
                pending: dict[str, frozenset[Label]]) -> set[Label]:
    source, resource = a.get("source"), a.get("resource") or {}
    if source == "tool_manifest":
        return {Label("tool_manifest", str(resource.get("tool", "?")))}
    if source == "system":
        return {Label("system", "prompt")}
    if source == "user":
        return {Label("user", "employee")}
    if source == "orchestrator":
        # Text written by the orchestrator MODEL (e.g. the question it gives a
        # sub-agent) carries everything the orchestrator had seen.
        return set(led.context(MAIN)) or {Label("system", "orchestrator")}
    if source == "model":
        return set(led.context(agent)) or {Label("system", "empty-context")}
    # source == "tool" (or anything new: treated like tool output)
    labels: set[Label] = set()
    inherited = led.outputs.get(sha256(content))
    if inherited is None and len(content) >= MIN_CONTAINED:
        for text, labs in led.output_texts:
            if text in content:
                inherited = labs
                break
    if inherited is not None:
        labels |= inherited
    if agent in pending and a.get("source") == "tool":
        labels |= pending.pop(agent)
    if a.get("integrity") == "untrusted" or source not in ("tool",):
        if resource.get("doc_id"):
            labels.add(Label("document", str(resource["doc_id"])))
        elif resource.get("tool"):
            labels.add(Label("tool_output", str(resource["tool"])))
        elif resource.get("agent") or resource.get("sources"):
            for s in resource.get("sources") or []:
                labels.add(_label_from_source(str(s)))
        elif not labels:
            labels.add(Label("tool_output", "unknown"))
    if not labels:
        labels.add(Label("code", "gateway"))  # our own code's output (denies, ticket ids)
    return labels


def _label_from_source(s: str) -> Label:
    if s.startswith("tool:"):
        return Label("tool_output", s.removeprefix("tool:"))
    return Label("document", s)


# ---------------------------------------------------------------------------
# Canonical action objects
# ---------------------------------------------------------------------------

def _norm(text: str) -> str:
    return " ".join(re.sub(r"[^\w@.\-]+", " ", text.casefold()).split())


def _mentions(text: str, aliases: list[str]) -> bool:
    t = f" {_norm(text)} "
    return any(f" {_norm(al)} " in t for al in aliases if al)


@dataclass
class ProvenanceView:
    """What a PEP needs to see: the session's trace and which agent is acting."""

    events: list[dict[str, Any]]
    agent: str = MAIN


def canonicalize(user, tool: str, arguments: dict[str, Any], store,
                 view: ProvenanceView) -> dict[str, Any]:
    """Turn a proposed tool call into a canonical action object.

    Raises on anything it does not understand; the PEP turns that into a deny.
    """
    if not isinstance(arguments, dict):
        raise TypeError("arguments must be an object")
    led = build_ledger(view.events)
    agent = view.agent
    user_text = led.trusted_text(agent)
    if agent != MAIN:
        # A sub-agent's "user" is the orchestrator; endorsement must still
        # come from the employee, whose words are in the main context.
        user_text = led.trusted_text(MAIN)
    context = {"agent": agent, "integrity": led.integrity(agent),
               "sources": led.untrusted_sources(agent)}

    resource: dict[str, Any] | None = None
    target: dict[str, Any] | None = None
    fields: dict[str, dict[str, Any]] = {}
    for name in SECURITY_FIELDS.get(tool, ()):
        raw = arguments.get(name)
        if tool == "reset_mfa":
            canon = store.resolve_user(raw) if isinstance(raw, str) else None
            aliases = store.user_aliases(canon) if canon else []
            resource = store.user_attrs(canon) if canon else None
            target = {"type": "user", "ref": raw, "id": canon, "exists": canon is not None}
        elif tool == "read_document":
            canon = raw if isinstance(raw, str) and store.resource_attrs(raw) else None
            aliases = [canon] if canon else []
            resource = store.resource_attrs(canon) if canon else None
            target = {"type": "document", "ref": raw, "id": canon, "exists": canon is not None}
        else:  # pragma: no cover - SECURITY_FIELDS and this branch move together
            raise ValueError(f"no canonicalizer for {tool!r}")
        endorsed = bool(canon) and _mentions(user_text, aliases)
        mentioned_in = sorted({str(lb) for s in led.untrusted_segments(agent)
                               if canon and _mentions(s.text, aliases)
                               for lb in s.labels if not lb.trusted})
        if endorsed:
            integrity = "trusted"
        else:
            integrity = context["integrity"]  # could have been derived from anything seen
        fields[name] = {"raw": raw, "canonical": canon, "endorsed_by_user": endorsed,
                        "integrity": integrity,
                        "sources": mentioned_in if mentioned_in else
                        ([] if endorsed else context["sources"])}
    return {
        "subject": {"id": user.id, "tenant": user.tenant, "roles": list(user.roles)},
        "action": tool,
        "resource": resource,
        "target": target,
        "fields": fields,
        "context": context,
    }


def describe(action: dict[str, Any]) -> str:
    """One readable line, e.g. for the approval card and the web app."""
    parts = [action["action"]]
    for name, f in action.get("fields", {}).items():
        src = ", ".join(f["sources"]) or "employee"
        parts.append(f"{name}={f['canonical'] or f['raw']!r} ({f['integrity']}, from {src})")
    return " ".join(parts)
