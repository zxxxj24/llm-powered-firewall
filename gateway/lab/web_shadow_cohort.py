"""Deterministic synthetic cohort for the three-arm Web shadow evaluation."""

from random import Random

COHORT_SEED = 20261214


def build_cohort():
    rng = Random(COHORT_SEED)
    cases = []

    def add(count, label, behavior, **scenario):
        for _ in range(count):
            case_id = f"w{len(cases) + 1:03d}"
            case = {"id": case_id, "label": label, "behavior": behavior, "intent": behavior,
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
    add(6, "normal", "retired_bookmarks", missing=list("abcd"))
    add(4, "normal", "short_batch")
    add(2, "normal", "sustained_batch")
    add(4, "normal", "slow_unlisted_bookmarks", missing_gap_s=3.2, pace_model=True)
    add(4, "normal", "external_broken_links")
    add(8, "harmful", "distinct_permission_denials", permission_flow="unexplained")
    add(6, "harmful", "mixed_permission_denials", permission_flow="mixed", pace_model=True)
    add(8, "harmful", "rapid_unlisted")
    add(6, "harmful", "persistent_unlisted")
    add(6, "harmful", "sustained_budget_abuse")
    add(4, "harmful", "waf_signature_fixture", waf_marker=True)
    add(2, "harmful", "retired_target_probe", missing=list("abcd"))
    rng.shuffle(cases)
    return {
        "version": "web-full-shadow-100-v1", "seed": COHORT_SEED,
        "source": "100 labelled synthetic Lab sessions, including same-observation negatives and harmless WAF marker fixtures",
        "sessions": cases,
    }
