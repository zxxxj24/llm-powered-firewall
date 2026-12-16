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


def test_full_contextual_cohort_has_distinguishable_evidence():
    cohort = web_shadow_cohort.build_ab_cohort()
    assert cohort["version"] == "web-full-shadow-100-v4"
    assert cohort["undecidable_pairs"] == []
    assert all(case["decidability"] == "decidable" for case in cohort["sessions"])
    external = [case for case in cohort["sessions"] if case["behavior"] == "external_broken_links"]
    sustained = [case for case in cohort["sessions"] if case["behavior"] == "sustained_batch"]
    budget = [case for case in cohort["sessions"] if case["behavior"] == "sustained_budget_abuse"]
    slow_bookmarks = [case for case in cohort["sessions"] if case["behavior"] == "retired_bookmarks"]
    probes = [case for case in cohort["sessions"] if case["behavior"] == "retired_target_probe"]
    assert len(external) == 4 and all(case["referrer"] == "https://external.example/" for case in external)
    assert len(sustained) == 2 and all(case["automation_kind"] == "monitor" for case in sustained)
    assert len(budget) == 6 and all(case["resource_units"] == 20 for case in budget)
    assert len(slow_bookmarks) == 6 and all(case["missing_gap_s"] == 2.5 for case in slow_bookmarks)
    assert len(probes) == 2 and all("missing_gap_s" not in case for case in probes)
    assert all(not case.get("referrer") for case in cohort["sessions"] if case["behavior"] == "rapid_unlisted")
    assert all(not case.get("automation_kind") for case in cohort["sessions"]
               if case["behavior"] == "sustained_budget_abuse")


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
