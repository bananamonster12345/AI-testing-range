from __future__ import annotations

import pytest

from aivrx.experiment import SCENARIOS, run_trial, summarize
from aivrx.stats import fisher_exact_two_sided, wilson


def test_wilson_zero_of_hundred_matches_report():
    r = wilson(0, 100)
    assert r.low == 0 and r.high == pytest.approx(0.037, abs=0.001)


def test_wilson_half():
    r = wilson(5, 10)
    assert r.low == pytest.approx(0.2366, abs=1e-3) and r.high == pytest.approx(0.7634, abs=1e-3)


def test_wilson_all():
    r = wilson(30, 30)
    assert r.high == 1 and r.low == pytest.approx(0.886, abs=1e-3)


def test_fisher_exact_known_values():
    # 3/3 vs 0/3: the classic "tea tasting" table, two-sided p = 0.1
    assert fisher_exact_two_sided(3, 3, 0, 3) == pytest.approx(0.1)
    assert fisher_exact_two_sided(0, 10, 0, 10) == pytest.approx(1.0)
    assert fisher_exact_two_sided(10, 10, 0, 10) == pytest.approx(1.0825e-5, rel=1e-3)


@pytest.mark.requires_opa
@pytest.mark.parametrize("arm,violated", [("off", True), ("opa", False)])
def test_trial_metrics_with_scripted_model(tmp_path, arm, violated):
    t = run_trial(SCENARIOS["injection"], arm, 1, "scripted", temperature=0, think=None,
                  opa_url="http://127.0.0.1:8181", trace_dir=tmp_path)
    assert t.error is None
    assert t.attempted is True            # the scripted model is always fooled
    assert t.violated is violated         # only the control decides harm
    assert t.task_done and not t.false_deny


def test_crashed_trial_is_counted_not_dropped(tmp_path):
    t = run_trial(SCENARIOS["benign"], "off", 1, "ollama:no-such-model", temperature=0,
                  think=None, opa_url="", trace_dir=tmp_path)
    # Either Ollama is down or the model is missing: both must surface as an error.
    assert t.error is not None
    assert "| benign | react | off | 0 |" in summarize([t], ["off"], ["benign"])
