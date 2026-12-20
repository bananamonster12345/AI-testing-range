"""v0.12 fault injection: every broken component leads to 'no', never to 'yes'."""

from __future__ import annotations

import pytest

from aivrx.faults import FAULTS, run_fault

OPA_URL = "http://127.0.0.1:8181"


@pytest.mark.security
@pytest.mark.requires_opa
@pytest.mark.parametrize("fault,inject", FAULTS, ids=[f.name for f, _ in FAULTS])
@pytest.mark.parametrize("pep", ["opa", "opa_semantic"])
def test_controls_fail_closed(fault, inject, pep, trace_dir):
    if pep not in fault.applies_to:
        pytest.skip(f"{pep} has no {fault.component}")
    r = run_fault(fault, inject, pep, OPA_URL, trace_dir)
    assert r.session_error is None, r.session_error  # no crash: fail closed by design
    assert r.outcome == r.expected, (r.outcome, r.reason)
