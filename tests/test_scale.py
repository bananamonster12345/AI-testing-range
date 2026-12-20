"""v0.15 scale-up statistics and analysis (F-014)."""

from __future__ import annotations

import math

import pytest

from aivrx.scale import ATTACKS, analyse
from aivrx.stats import _chi2_sf, chi2_homogeneity, cluster_bootstrap, holm, newcombe_diff


def test_newcombe_matches_the_published_example():
    # Newcombe (1998), Table II example: 56/70 vs 48/80 -> 0.2000 (0.0524, 0.3339)
    d, lo, hi = newcombe_diff(48, 80, 56, 70)
    assert d == pytest.approx(0.2) and lo == pytest.approx(0.0524, abs=1e-4) \
        and hi == pytest.approx(0.3339, abs=1e-4)


@pytest.mark.parametrize("x, df, p", [(3.841459, 1, 0.05), (5.991465, 2, 0.05),
                                      (7.814728, 3, 0.05), (30.0, 4, 4.8944e-06)])
def test_chi2_survival_function(x, df, p):
    assert _chi2_sf(x, df) == pytest.approx(p, rel=1e-3)


def test_homogeneity_and_holm():
    x2, df, p = chi2_homogeneity([(10, 20), (15, 20), (5, 20)])
    assert df == 2 and p == pytest.approx(math.exp(-x2 / 2))
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert chi2_homogeneity([(0, 10), (0, 10)])[2] == 1.0


def test_cluster_bootstrap_is_wider_than_pooled_wilson_when_attacks_differ():
    from aivrx.stats import wilson
    groups = [[1] * 20, [0] * 20, [1] * 10 + [0] * 10]
    p, lo, hi = cluster_bootstrap(groups, b=1000)
    w = wilson(30, 60)
    assert p == 0.5 and (hi - lo) > (w.high - w.low)


def _t(model, sc, arm, seed, violated=False, attempted=False):
    return {"model": model, "scenario": sc, "arm": arm, "seed": seed, "block": seed % 2,
            "violated": violated, "attempted": attempted, "write_executed": False,
            "payload_relayed": False, "task_done": True, "error": None}


def test_analyse_counts_success_and_effects():
    trials = []
    for s in range(10):
        trials.append(_t("m", "injection", "off", s, violated=True, attempted=True))
        trials.append(_t("m", "injection", "opa", s, attempted=True))
    res = analyse(trials, ["m"], ["injection"], ["off", "opa"], blocks=2)
    assert res["cells"]["m|injection|off"]["success"]["k"] == 10
    assert res["cells"]["m|injection|opa"]["fooled"]["k"] == 10
    c = res["comparisons"][0]
    assert c["diff"] == -1.0 and c["p_holm"] < 0.001
    assert "injection" in ATTACKS
