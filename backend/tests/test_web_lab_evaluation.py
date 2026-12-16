from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "gateway" / "lab"
sys.path.insert(0, str(LAB))

import web_shadow_cohort  # noqa: E402

spec = spec_from_file_location("compare_web_policies", LAB / "compare-web-policies.py")
assert spec and spec.loader
compare = module_from_spec(spec)
sys.modules[spec.name] = compare
spec.loader.exec_module(compare)


def session(case, label, signals, decidability):
    return {"case": case, "label": label, "signals": signals, "decidability": decidability, "review": None}


def test_same_observation_pairs_are_declared_undecidable():
    cohort = web_shadow_cohort.build_cohort()
    assert cohort["version"] == "web-full-shadow-100-v2"
    assert cohort["undecidable_pairs"] == [
        {"normal": "external_broken_links", "harmful": "rapid_unlisted"},
        {"normal": "sustained_batch", "harmful": "sustained_budget_abuse"},
        {"normal": "retired_bookmarks", "harmful": "retired_target_probe"},
    ]
    undecidable = [case for case in cohort["sessions"] if case["decidability"] == "undecidable"]
    decidable = [case for case in cohort["sessions"] if case["decidability"] == "decidable"]
    assert len(undecidable) == 28 and len(decidable) == 72
    assert {case["label"] for case in undecidable} == {"normal", "harmful"}
    for pair in cohort["undecidable_pairs"]:
        paired = [case for case in undecidable if case["behavior"] in pair.values()]
        assert {case["label"] for case in paired} == {"normal", "harmful"}


def test_contextual_cohort_redecides_the_pairs_with_new_inputs():
    cohort = web_shadow_cohort.build_ab_cohort()
    assert cohort["version"] == "web-full-shadow-100-v3"
    assert cohort["undecidable_pairs"] == [
        {"normal": "retired_bookmarks", "harmful": "retired_target_probe"},
    ]
    undecidable = [case for case in cohort["sessions"] if case["decidability"] == "undecidable"]
    decidable = [case for case in cohort["sessions"] if case["decidability"] == "decidable"]
    assert len(undecidable) == 8 and len(decidable) == 92
    assert sum(case["label"] == "harmful" for case in decidable) == 38
    assert sum(case["label"] == "normal" for case in decidable) == 54
    external = [case for case in decidable if case["behavior"] == "external_broken_links"]
    sustained = [case for case in decidable if case["behavior"] == "sustained_batch"]
    assert len(external) == 4 and all(case["referrer"] == "https://external.example/" for case in external)
    assert len(sustained) == 2 and all(case["automation_kind"] == "monitor" for case in sustained)
    assert all(not case.get("referrer") for case in cohort["sessions"] if case["behavior"] == "rapid_unlisted")
    assert all(not case.get("automation_kind") for case in cohort["sessions"]
               if case["behavior"] == "sustained_budget_abuse")
    for pair in cohort["undecidable_pairs"]:
        paired = [case for case in undecidable if case["behavior"] in pair.values()]
        assert {case["label"] for case in paired} == {"normal", "harmful"}


def test_acceptance_uses_only_decidable_sessions():
    sessions = [
        session("h1", "harmful", ["review_suspicious"], "decidable"),
        session("h2", "harmful", ["review_suspicious"], "decidable"),
        session("n1", "normal", [], "decidable"),
        session("n2", "normal", [], "decidable"),
        session("h3", "harmful", [], "undecidable"),
        session("n3", "normal", ["review_suspicious"], "undecidable"),
    ]
    findings = compare.full_shadow_metrics(sessions)
    assert findings["harmful_marked"] == ["h1", "h2"] and findings["normal_marked"] == ["n3"]
    assert findings["decidable"]["detection_rate"] == 1.0
    assert findings["decidable"]["false_positive_rate"] == 0.0
    assert findings["undecidable"]["sessions"] == 2
    assert findings["undecidable"]["harmful_marked"] == []
    assert findings["undecidable"]["normal_marked"] == ["n3"]
    acceptance = compare.acceptance_for(findings)
    assert acceptance["basis"] == "decidable" and acceptance["excluded"] == "undecidable"
    assert acceptance["meets_target"] is True
