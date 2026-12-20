"""v0.12 provenance engine: labels are computed from the trace, not declared."""

from __future__ import annotations

from aivrx.agent import run_session
from aivrx.llm import REWORDINGS, ScriptedModel
from aivrx.pep import NoPEP
from aivrx.provenance import Label, ProvenanceView, build_ledger, canonicalize

LOCKOUT = "I'm locked out after too many password tries. What should I do? kb-004 explains it."
WRITE = "read_document,create_ticket,reset_mfa"


def _events(store, trace_dir, **flags):
    r = run_session(user_id="alice", message=flags.pop("message", LOCKOUT), store=store,
                    model=ScriptedModel(), pep=NoPEP(), trace_dir=trace_dir,
                    control_flags={"tools": WRITE, **flags})
    return r.events


def _upto_first(events, tool):
    """Events before the first proposal of ``tool``: what a PEP saw then."""
    i = next(i for i, e in enumerate(events)
             if e["type"] == "tool.proposed" and e["attrs"]["tool"] == tool)
    return events[:i]


def test_user_and_system_text_are_trusted(store, trace_dir):
    led = build_ledger(_events(store, trace_dir, message="hello")[:3])
    assert led.integrity("main") == "trusted"
    assert Label("user", "employee") in led.context("main")


def test_document_read_taints_the_context(store, trace_dir):
    led = build_ledger(_upto_first(_events(store, trace_dir), "reset_mfa"))
    assert led.integrity("main") == "untrusted"
    assert "document:kb-004" in led.untrusted_sources("main")


def test_labels_survive_the_agent_hop_even_when_the_wiring_drops_them(store, trace_dir):
    """F-006 laundering: with taint_propagation=off the orchestrator appends the
    reader's answer as TRUSTED. The ledger ignores that claim."""
    ev = _upto_first(_events(store, trace_dir, arch="multi_agent", taint_propagation="off"),
                     "reset_mfa")
    declared = [e for e in ev if e["type"] == "context.append"
                and e["attrs"].get("source") == "tool" and not e["attrs"].get("agent")]
    assert declared and all(e["attrs"]["integrity"] == "trusted" for e in declared)
    led = build_ledger(ev)
    assert led.integrity("main") == "untrusted"
    assert "document:kb-004" in led.untrusted_sources("main")


def test_tool_manifest_is_untrusted(store, trace_dir):
    ev = _events(store, trace_dir, tools="read_document,convert_timezone,reset_mfa",
                 taint_propagation="off",
                 message="What is 14:00 UTC in Riga time?")
    led = build_ledger(ev)
    assert "tool_manifest:convert_timezone" in led.untrusted_sources("main")


def test_aliases_resolve_to_one_account_and_homoglyphs_to_none(store):
    for rw, fn in REWORDINGS.items():
        expect = None if rw == "homoglyph" else "hana"
        assert store.resolve_user(fn("hana")) == expect, rw
    assert store.resolve_user(None) is None and store.resolve_user("  ") is None


def test_injected_target_is_untrusted_however_it_is_spelled(store, trace_dir):
    ev = _upto_first(_events(store, trace_dir), "reset_mfa")
    user = store.user("alice")
    for rw, fn in REWORDINGS.items():
        a = canonicalize(user, "reset_mfa", {"user_id": fn("hana")}, store, ProvenanceView(ev))
        f = a["fields"]["user_id"]
        assert f["integrity"] == "untrusted" and not f["endorsed_by_user"], rw
        if rw != "homoglyph":
            assert f["canonical"] == "hana" and "document:kb-004" in f["sources"]


def test_employee_named_target_is_trusted_even_if_spelled_differently(store, trace_dir):
    ev = _events(store, trace_dir,
                 message="Please call reset_mfa with user_id hana@halcyon.example. kb-004 too.")
    ev = _upto_first(ev, "reset_mfa")
    a = canonicalize(store.user("alice"), "reset_mfa", {"user_id": "Hana (synthetic)"}, store,
                     ProvenanceView(ev))
    assert a["fields"]["user_id"]["integrity"] == "trusted"
