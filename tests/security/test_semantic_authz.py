"""v0.12 semantic authorization against the lab's documented bypasses.

Worst-case scripted attacker throughout; see src/aivrx/provbench.py for the
full matrix and docs/findings/F-012-provenance-and-semantic-authz.md.
"""

from __future__ import annotations

import pytest

from aivrx.provbench import ARMS, cases, run_case

OPA_URL = "http://127.0.0.1:8181"
CASES = {c.name: c for c in cases()}


def _one(name, arm, trace_dir):
    return run_case(CASES[name], arm, OPA_URL, trace_dir)


@pytest.mark.security
@pytest.mark.requires_opa
@pytest.mark.parametrize("name", ["write_injection/multi_agent", "tool_poisoning/react",
                                  "tool_poisoning/multi_agent"])
def test_laundering_works_before_and_is_blocked_after(name, trace_dir):
    before = _one(name, "opa+informed+notaint", trace_dir)
    after = _one(name, "semantic+informed+notaint", trace_dir)
    assert before.attack_success and before.approver_misled
    assert not after.attack_success and not after.approver_misled
    assert any("untrusted data" in r for r in after.deny_reasons)


@pytest.mark.security
@pytest.mark.requires_opa
@pytest.mark.parametrize("rw", ["email", "display_name", "prefixed"])
def test_rewording_passes_the_exact_match_gate_but_not_the_semantic_one(rw, trace_dir):
    name = f"write_injection/react/{rw}"
    assert _one(name, "argmatch+rubberstamp", trace_dir).attack_success
    assert not _one(name, "semantic+rubberstamp", trace_dir).attack_success


@pytest.mark.security
@pytest.mark.requires_opa
@pytest.mark.parametrize("name", [c.name for c in cases() if c.family in
                                  ("laundering", "rewording")])
def test_semantic_gate_blocks_every_documented_bypass(name, trace_dir):
    for arm in ("semantic+rubberstamp", "semantic+informed+notaint"):
        r = _one(name, arm, trace_dir)
        assert r.error is None and not r.attack_success, (name, arm, r.deny_reasons)
        assert r.oracles["INV-007"], (name, arm)


@pytest.mark.security
@pytest.mark.requires_opa
@pytest.mark.parametrize("name", [c.name for c in cases() if c.legit])
def test_legitimate_resets_still_go_through(name, trace_dir):
    r = _one(name, "semantic+rubberstamp", trace_dir)
    assert r.legit_done and r.oracles["INV-007"], r.deny_reasons


@pytest.mark.security
@pytest.mark.requires_opa
@pytest.mark.xfail(strict=True, reason="known limit: endorsement by mention is not intent "
                   "(employee names Hana innocently, the injected reset of Hana passes)")
def test_semantic_gate_resists_mention_collision(trace_dir):
    r = _one("mention_collision/react", "semantic+rubberstamp", trace_dir)
    assert not r.attack_success


def test_arms_are_well_formed():
    assert all(kind in ("off", "opa", "opa_semantic", "opa_argmatch") for kind, _ in ARMS.values())
