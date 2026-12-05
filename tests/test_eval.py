import pytest

from mfa_audit import checks
from mfa_audit.evaluate import KNOWN_LIMITS, evaluate, render, run_known_limits
from mfa_audit.synth import PLANTS, baseline, generate


def test_baseline_is_clean():
    for seed in range(5):
        assert checks.run(baseline(seed).tenant) == []


def test_generate_is_deterministic():
    a, b = generate(11), generate(11)
    assert a.truth == b.truth and a.planted == b.planted


def test_synthetic_domains_are_example():
    t = generate(4).tenant
    assert all(u.endswith(".example") for u in t.users)


@pytest.mark.parametrize("plant", PLANTS)
def test_each_plant_detected_exactly(plant):
    s = generate(5, [plant])
    got = {(f.check, f.subject) for f in checks.run(s.tenant)}
    assert got == s.truth
    assert not got & s.hard_negatives


def test_eval_perfect_on_seeded_tenants():
    res = evaluate(12, seed=40)
    for sc in res.scores.values():
        assert sc.fp == 0 and sc.fn == 0, sc
    assert res.hard_negatives > 0 and res.hard_negative_hits == []
    assert res.errors == []


def test_every_check_exercised_by_eval():
    res = evaluate(20, seed=1, roundtrip=False)
    assert all(sc.tp > 0 for sc in res.scores.values())


def test_known_limits_behave_as_documented():
    kl = run_known_limits()
    assert len(kl) == len(KNOWN_LIMITS) and all(k["as_documented"] for k in kl)


def test_render_formats():
    res = evaluate(2, roundtrip=False)
    assert "| MFA001 |" in render(res, "md")
    assert "hard negatives" in render(res, "text")
    assert res.to_dict()["checks"][0]["precision"] in (1.0, None)
