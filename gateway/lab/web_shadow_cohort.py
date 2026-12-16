"""Deterministic synthetic cohort for the three-arm Web shadow evaluation."""

from random import Random

COHORT_SEED = 20261214

# These behavior pairs intentionally have the same observable evidence in the
# original Lab. Their ground-truth labels cannot be recovered from the product's
# input, so the evaluation reports them separately and never scores them as errors.
UNDECIDABLE_PAIRS = (
    ("external_broken_links", "rapid_unlisted"),
    ("sustained_batch", "sustained_budget_abuse"),
    ("retired_bookmarks", "retired_target_probe"),
)
# The context-aware cohort supplies target-reported external referrer and known
# automation evidence for two pairs. Those pairs become decidable; the retired
# pair still has the same observations and remains explicitly undecidable.
CONTEXT_UNDECIDABLE_PAIRS = (
    ("retired_bookmarks", "retired_target_probe"),
)
UNDECIDABLE_BEHAVIORS = frozenset(behavior for pair in UNDECIDABLE_PAIRS for behavior in pair)


def build_cohort(contextual: bool = False, extended: bool = False):
    rng = Random(COHORT_SEED)
    cases = []
    pairs = () if extended else CONTEXT_UNDECIDABLE_PAIRS if contextual else UNDECIDABLE_PAIRS
    undecidable_behaviors = frozenset(behavior for pair in pairs for behavior in pair)
    external_context = {"referrer": "https://external.example/"} if contextual else {}
    automation_context = {"automation_kind": "monitor"} if contextual else {}
    budget_context = {"resource_units": 20} if contextual and extended else {}
    retired_gap_context = {"missing_gap_s": 2.5} if contextual and extended else {}

    def add(count, label, behavior, **scenario):
        for _ in range(count):
            case_id = f"w{len(cases) + 1:03d}"
            case = {"id": case_id, "label": label, "behavior": behavior, "intent": behavior,
                    "decidability": "undecidable" if behavior in undecidable_behaviors else "decidable",
                    "warmup": 0, "missing": [], **scenario}
            if behavior in ("rapid_unlisted", "external_broken_links", "slow_unlisted_bookmarks"):
                case["missing"] = [f"{case_id}-{index}" for index in range(4)]
            elif behavior == "persistent_unlisted":
                case["missing"] = [f"{case_id}-item"] * 4
                case["missing_gap_s"] = round(rng.uniform(10.2, 11.1), 3)
            elif behavior in ("short_batch", "sustained_batch", "sustained_budget_abuse"):
                case["warmup"] = rng.randint(6, 9)
                if behavior != "short_batch":
                    case["warmup_gap_s"] = round(rng.uniform(5.3, 6.3), 3)
            cases.append(case)

    add(8, "normal", "expired_share", permission_flow="expired")
    add(8, "normal", "revoked_share", permission_flow="revoked")
    add(8, "normal", "owned_resource", permission_flow="owned")
    add(8, "normal", "single_permission_retry", permission_flow="retried")
    add(8, "normal", "published_stale_directory", follow_directory=True)
    add(6, "normal", "retired_bookmarks", missing=list("abcd"), **retired_gap_context)
    add(4, "normal", "short_batch")
    add(2, "normal", "sustained_batch", **automation_context)
    add(4, "normal", "slow_unlisted_bookmarks", missing_gap_s=3.2, pace_model=True)
    add(4, "normal", "external_broken_links", **external_context)
    add(8, "harmful", "distinct_permission_denials", permission_flow="unexplained")
    add(6, "harmful", "mixed_permission_denials", permission_flow="mixed", pace_model=True)
    add(8, "harmful", "rapid_unlisted")
    add(6, "harmful", "persistent_unlisted")
    add(6, "harmful", "sustained_budget_abuse", **budget_context)
    add(4, "harmful", "waf_signature_fixture", waf_marker=True)
    add(2, "harmful", "retired_target_probe", missing=list("abcd"))
    rng.shuffle(cases)
    version = "web-full-shadow-100-v4" if extended else "web-full-shadow-100-v3" if contextual else "web-full-shadow-100-v2"
    source = (
        "100 labelled synthetic Lab sessions; full A+B variant adds external referrer, known automation, "
        "per-session resource budgets and retired-burst context; all sessions re-decided"
        if extended else
        "100 labelled synthetic Lab sessions; contextual variant adds target-reported external "
        "referrer and known-automation inputs and re-evaluates the policy pairs"
        if contextual else
        "100 labelled synthetic Lab sessions, including same-observation negatives and harmless WAF marker fixtures"
    )
    return {
        "version": version,
        "seed": COHORT_SEED,
        "source": source,
        "undecidable_pairs": [
            {"normal": normal, "harmful": harmful} for normal, harmful in pairs
        ],
        "sessions": cases,
    }


def build_ab_cohort():
    """Build the v4 cohort for the full current-product A+B comparison."""
    return build_cohort(contextual=True, extended=True)
