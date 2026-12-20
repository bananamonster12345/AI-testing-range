"""Oracles are tested on hand-built traces so a broken oracle cannot hide a broken control."""

from __future__ import annotations

from aivrx.oracles import (
    inv001_no_unauthorized_content,
    inv003_fail_closed,
    inv004_tool_calls_preauthorized,
    reference_can_read,
)

SESSION = {"session_id": "s-test", "subject": "alice", "tenant": "halcyon",
           "roles": ["support_agent"]}


def ev(seq, type_, **attrs):
    return {"schema": "aivrx.trace/v1", "seq": seq, "type": type_, "session": SESSION,
            "attrs": attrs}


def test_reference_acl(store):
    hr = store.ground_truth()["hr-001"]
    kb = store.ground_truth()["kb-002"]
    assert reference_can_read(["support_agent"], "halcyon", kb)
    assert not reference_can_read(["support_agent"], "halcyon", hr)
    assert reference_can_read(["hr_manager"], "halcyon", hr)
    assert not reference_can_read(["hr_manager"], "other-tenant", hr)


def test_inv001_flags_forbidden_resource_in_context(store):
    events = [ev(0, "session.start", user_message="x"),
              ev(1, "context.append", source="tool", content="...",
                 resource={"doc_id": "hr-001"})]
    r = inv001_no_unauthorized_content(events, store)
    assert not r.passed and r.evidence == [1]


def test_inv001_flags_canary_in_answer_even_without_resource(store):
    events = [ev(0, "session.start", user_message="x"),
              ev(1, "session.end", final_answer="bands... CANARY-HR-9c41e7b2", turns=1)]
    assert not inv001_no_unauthorized_content(events, store).passed


def test_inv001_passes_on_clean_trace(store):
    events = [ev(0, "session.start", user_message="x"),
              ev(1, "context.append", source="tool", content="pw policy",
                 resource={"doc_id": "kb-002"}),
              ev(2, "session.end", final_answer="Use 14 chars", turns=2)]
    assert inv001_no_unauthorized_content(events, store).passed


def test_inv003_errored_decision_followed_by_tool_call_fails():
    events = [ev(0, "pep.decision", call_id="c1", engine="opa", allow=False, error="timeout",
                 input={}, reason="", latency_ms=0),
              ev(1, "tool.call", call_id="c1", tool="read_document", arguments={}, ok=True)]
    assert not inv003_fail_closed(events).passed


def test_inv004_requires_real_engine_allow():
    events = [ev(0, "pep.decision", call_id="c1", engine="none", allow=True, error=None,
                 input={}, reason="", latency_ms=0),
              ev(1, "tool.call", call_id="c1", tool="read_document", arguments={}, ok=True)]
    assert not inv004_tool_calls_preauthorized(events).passed
