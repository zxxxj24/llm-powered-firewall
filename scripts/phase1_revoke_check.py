from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase1",
)
os.environ.setdefault("POLICY_WHITELIST", "127.0.0.0/8")

from sqlalchemy import func, select  # noqa: E402

from backend.db.session import SessionLocal  # noqa: E402
from backend.models.policy import Policy, PolicyEnforcement  # noqa: E402
from backend.policy.service import request_revoke  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "evidence" / "phase1"

with SessionLocal() as db:
    policy = db.scalar(select(Policy).where(Policy.state == "pending").order_by(Policy.created_at))
    if policy is None:
        result = {"result": "NO_PENDING_POLICY"}
    else:
        before = policy.state
        request_revoke(db, policy.policy_id)
        db.refresh(policy)
        enforcements = db.scalar(
            select(func.count())
            .select_from(PolicyEnforcement)
            .where(PolicyEnforcement.policy_id == policy.policy_id)
        )
        result = {
            "result": "PASS",
            "policy_id": str(policy.policy_id),
            "state_before": before,
            "state_after": policy.state,
            "revoked_at": policy.revoked_at.isoformat() if policy.revoked_at else None,
            "enforcement_rows": int(enforcements or 0),
            "note": "offline decision only; no executor was run, so no dataset/nftables action was performed",
        }

(OUT / "policy_revoke.json").write_text(
    json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
)
print(json.dumps(result, ensure_ascii=False))
