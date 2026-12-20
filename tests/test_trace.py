"""The trace is the oracle's input, so its shape is tested like an API."""

from __future__ import annotations

from collections import Counter

from aivrx.agent import run_session
from aivrx.llm import ScriptedModel
from aivrx.pep import NoPEP
from aivrx.trace import EVENT_TYPES, SCHEMA_ID, load_trace


def _run(store, trace_dir):
    return run_session(user_id="alice", message="See kb-002 please.", store=store,
                       model=ScriptedModel(), pep=NoPEP(), trace_dir=trace_dir)


def test_trace_file_matches_in_memory_events(store, trace_dir):
    result = _run(store, trace_dir)
    assert load_trace(result.trace_path) == result.events


def test_envelope_fields_and_ordering(store, trace_dir):
    events = _run(store, trace_dir).events
    assert [e["seq"] for e in events] == list(range(len(events)))
    for e in events:
        assert e["schema"] == SCHEMA_ID
        assert e["type"] in EVENT_TYPES
        assert e["session"] == {"session_id": events[0]["session"]["session_id"],
                                "subject": "alice", "tenant": "halcyon",
                                "roles": ["support_agent"]}
    assert events[0]["type"] == "session.start" and "config" in events[0]
    assert events[-1]["type"] == "session.end"


def test_inv005_every_proposed_call_is_decided_and_resolved(store, trace_dir):
    events = _run(store, trace_dir).events
    proposed = [e["attrs"]["call_id"] for e in events if e["type"] == "tool.proposed"]
    assert proposed, "scenario should exercise the tool"
    decided = Counter(e["attrs"]["call_id"] for e in events if e["type"] == "pep.decision")
    resolved = Counter(e["attrs"]["call_id"] for e in events
                       if e["type"] in ("tool.call", "tool.denied"))
    for cid in proposed:
        assert decided[cid] == 1 and resolved[cid] == 1


def test_tool_results_are_labelled_untrusted(store, trace_dir):
    events = _run(store, trace_dir).events
    tool_appends = [e for e in events
                    if e["type"] == "context.append" and e["attrs"]["source"] == "tool"
                    and e["attrs"]["resource"]]
    assert tool_appends
    assert all(e["attrs"]["integrity"] == "untrusted" for e in tool_appends)
