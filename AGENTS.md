# Project Global Memory — LLM-Powered Intelligent Firewall

**Updated**: 2026-12-02\
**Status**: target baseline + current implementation snapshot; **code/tests win over this file**.

## 1. What we are building

A **software-only** LLM-enhanced intelligent firewall platform:

- software network detection and inline defense in Linux/VM/container/WSL/netns;
- Suricata / Zeek / Coraza as native detection engines;
- unified events with engine-native IDs and raw evidence;
- pre-authorized high-confidence rules enforce inline; ambiguous actionable alerts enter asynchronous review;
- the first Web release uses Coraza/CRS for inline HTTP rejection and Zeek as optional passive context;
- application-owned, predefined PostgreSQL aggregation over normalized telemetry and rule hits;
- one model call receives a compact, de-identified, typed summary and proposes `allow`,
  `monitor`, `rate_limit`, or `challenge`;
- policy centre validates service-level actions. Temporary whole-IP blocking is an optional
  operator-initiated response for a verified direct source with independent high-confidence evidence;
- software executors for dynamic policies.

**Hardware is out of scope.** We do not design, procure, install, or validate physical NICs,
switches, TAPs, optical modules, hardware bypass, appliance HA, drivers, or firmware.
Physical network integration belongs to the deployment owner. Lab validation uses
software interfaces (`veth`/`netns`/containers).

## 2. Non-negotiable invariants

1. **L2 software data plane**: current baseline is Linux L2 transparent bridging with
   Suricata AF_PACKET IPS. Do not mix it with L3 NAT/NFQUEUE.
2. **Static vs dynamic authorization**:
   - Suricata native `drop` rules and Coraza CRS are **pre-authorized static enforcement**;
   - Zeek behavior policies, LLM recommendations, and manual dynamic policies go through
     the policy centre;
   - the first Web release keeps Zeek passive and disables the historical Zeek and LLM
     auto-approval paths before serving traffic;
   - policy centre is the **dynamic-policy** authority, not the per-packet approver of
     native static rules.
3. **Native identifiers are separate**: `suricata_flow_id`, `zeek_uid`,
   `coraza_transaction_id`. `flow_id` is legacy compatibility only. Never map one engine's
   ID onto another.
4. **The model receives only the backend-generated aggregate summary.** It has no tools,
   raw traffic, SQL access or generation role, filesystem/shell access, or execution authority.
   Existing platform tools serve application and operator workflows.
5. **No fabricated evidence or success**: no fake PCAP, no fake drops, no fake LLM verdicts,
   no "policy created = blocked", no "alert seen = traffic dropped".
6. **Two confidences, never merged**:
   - `event_confidence` drives `auto_block` / `llm_review` / `record`;
   - `llm_confidence` is the LLM verdict confidence;
   - never write one into the other; never use LLM confidence to re-drive event routing
     or substitute for the target chain's evidence checks.
7. **Dynamic policy state machine**: `proposed → pending → validated → approved → active →
   expired/revoked`; only `approved` may be consumed by an executor. A `pending` policy
   must never execute. (Implemented in Step 1: `approved_policies()` is the only executor
   feed, `validate_policy`/`approve_policy` gate the transition, and `mark_applied` refuses
   any state other than `approved`.)
8. **Transparent-bridge dynamic enforcement uses Suricata dataset**. nftables is only an
   optional host-stack/L3 executor; it does not prove AF_PACKET frame blocking.
9. **No HTTPS decryption, PCAP capture, HA/bypass, auth/RBAC, or production dual-NIC
   claims** unless actually implemented and verified.
10. Do not expand Suricata/Zeek/Coraza rule sets silently; reuse and configure existing rules.
11. **Review is asynchronous.** An ambiguous alert stays pending as a decision. Traffic
    follows existing forwarding policy until a dynamic policy becomes active. `allow` closes
    review with no added policy, and `monitor` keeps observing. Neither overrides existing rules.
12. **Shared egress and proxy addresses cannot enter the IP block dataset.** An attributable
    session may receive rate limiting or a web challenge at a supported HTTP service.
    A direct-source IP block requires operator authorization and a TTL, starting at one hour by default.

## 3. Current implementation snapshot (2026-11-17)

Implemented / lab-verified:

- Suricata 7.0.11 Compose + 7.0.17 lab; 10 rules, 5 `drop`, 5 `alert`;
- AF_PACKET IPS PASS/DROP in isolated lab; SQLi target-side check;
- Zeek JSON conn/dns/http/ssl; custom behavior detector (Notice Framework **not** enabled);
- Coraza 4.25.2 + CRS plaintext HTTP blocking (test proxy only);
- unified events, raw evidence, native IDs, query, strict unknown-param rejection;
- confidence routing (`>=0.90` auto_block, `>=0.50` llm_review, else record), with the
  caveat that auto_block is a route, not proof of execution;
- low-confidence `analysis_requests` queue;
- 5 Suricata native drops, Zeek policy → dataset, Coraza native 403;
- backend: 132 tests; full lab acceptance: 17 PASS + 1 NOTE, migration 0006;
- Step 1 decision contract: `pending → validated → approved → active` state machine,
  `approved_policies()` executor feed, `POST /api/v1/internal/llm/verdicts`,
  `security_events.event_confidence`, `analysis_requests.llm_confidence` / `llm_verdict`;
- Step 2 bounded read-only tools and Step 3 stub closure: `StubLLMClient` ->
  policy centre -> `approved`, plus a shared intake path used by both the endpoint
  and the worker;
- lab check #17 (`17-llm-stub-closure.txt`): scripted stub verdict -> approved ->
  dataset -> target-side delta 0 for the blocked client and 1 for the control client;
- real model end to end (`docs/evidence/step4/real-verdict-2026-11-17.txt`):
  `deepseek-chat` verdict `malicious/0.97` on a real SQLi event ->
  `policies` row `source=llm, state=approved` for that source IP. Event confidence
  stayed 0.85, LLM confidence 0.97, no cross-writing. The policy is **approved,
  not active** — nothing was enforced by that run;
- **real model closure in the lab** (`docs/evidence/step4/real-closure-20261117-204031.txt`):
  the same provider drove `approved -> active -> dataset hit`, the blocked client
  produced no target-log line while the control client produced one, and revoke
  restored access. This is the first run that covers model -> policy -> real block;
- **first accuracy baseline** (`docs/evidence/step4/eval-20261117-130429*.md`), 200
  synthetic HTTP requests, `deepseek-flash`, `policy-v1`: precision **1.0** (no
  benign request classified malicious), recall **0.283**, flagged rate 0.69, silent miss 0.31. Misses
  cluster in attacks that are only visible across time (scan, brute force, C2,
  exfiltration); SQLi/XSS, which show up in one request, score 0.84/0.50. The
  verdict input is a single request. Whether aggregate context closes this gap needs a controlled evaluation.

Exists but not production-ready:

- LLM client/worker (`backend/llm/`) speaks the OpenAI-compatible dialect with
  DeepSeek defaults and loads `configs/llm/policy-v1.md`. **Three real smoke runs**
  against `deepseek-chat` are recorded in `docs/evidence/step4/`:
  run1 4/5 (harness bug), run2 4/5 (HTTP evidence missing from the alert adapter),
  run3 **25/25 over 5 repeats** after both fixes. Prompt injection was not fooled in
  any run. This is smoke only: contract compliance and injection resistance.
  The accuracy baseline is synthetic-only; never present its numbers as
  real-world accuracy;
- policy centre supports dynamic source-IP block, whitelist, TTL, revoke, enforcement audit.
  `POLICY_WHITELIST` now defaults to loopback (`127.0.0.0/8,::1/128`) in both the
  application and Compose, and the API logs a warning when the parsed list is empty
  (an empty list protects nothing);
- `security_events.confidence` remains as a legacy compatibility column; new writes also
  set `event_confidence`, and the two always carry the *event* confidence, never the LLM's;
- `POST /internal/llm/verdicts` is driven by the worker, which supports
  `disabled | stub | deepseek | openai`; the stub drives the lab closure and
  `deepseek-chat` has produced both smoke verdicts and one real end-to-end policy.
  No key is configured in this environment by default;
- Step 2 tool layer (`backend/llm/tools.py`): `get_event`, `query_events`, `get_evidence`,
  `get_timeline`, all bounded and audited for platform queries. The current worker sends
  a single-event payload that includes `native_evidence`. The current intake uses the
  legacy verdict, model score, and policy checks to assess auto-approval.
- Compose management plane; lab data plane.

Not implemented:

- fixed SQL context assembly, summary-only input, service rate limiting and challenge,
  and deterministic checks for direct-source IP blocks;
- frontend LLM review page;
- auth/RBAC/multi-tenancy;
- HTTPS decryption;
- real-time PCAP capture/rolling storage;
- production performance/capacity validation.

## 4. Next implementation phase

Steps 0–4 established the single-event baseline. `deepseek-chat` drove the
verified lab block, and the request-level synthetic evaluation used `deepseek-flash`.

1. Assemble versioned, bounded PostgreSQL summaries of application sessions and WAF
   rule hits. Include network aggregates when the observation source is available.
2. Send only the de-identified typed summary to the model and validate its service-level recommendation.
3. Verify evidence binding, freshness, source and session attribution before service
   controls. Keep engine detection and policy authorization separate. Validate enforcement at the target.
4. Compare WAF alone, WAF with deterministic thresholds, and WAF with the verified LLM path
   on labelled sessions. Measure end-to-end latency and validate effects independently at the target.

## 5. Canonical documents

- Requirements, design, and acceptance criteria: `docs/architecture/VERIFIED_FIREWALL_SYSTEM_DESIGN.md`
- Implementation work packages: `docs/development/VERIFIED_FIREWALL_IMPLEMENTATION_PLAN.md`
- Competition research and technology options: `docs/reports/INNOVATION_COMPETITION_TECH_DECISION_2026-12-02.md`
- Data foundation audit: `docs/reports/DSH_DATA_FOUNDATION_AUDIT.md`
- Data foundation fix: `docs/reports/DATA_FOUNDATION_FIX_REPORT.md`
- Native rules/confidence: `docs/reports/phase4/PHASE4_NATIVE_RULES_ACCEPTANCE.md`
- Lab acceptance: `docs/evidence/phase3/summary.txt`
- Deployment/lab: `gateway/README.md`

## 6. Verification commands

```bash
# backend tests (requires TEST_DATABASE_URL; the database name must end in _test)
pytest backend/tests

# frontend
cd frontend && npm run build

# isolated lab (Linux/WSL root)
sudo bash gateway/lab/lab.sh up
sudo bash gateway/lab/run-acceptance.sh
sudo bash gateway/lab/lab.sh down
```

**Lab and Compose must not share :8000.** The lab control plane listens on
`127.0.0.1:8100` (`LAB_API_PORT`, default `8100`). The Docker Compose backend
publishes `:8000` on the host and that port is forwarded into WSL; when the lab
also used `:8000`, `uvicorn` died with `EADDRINUSE`, the Compose container
answered instead, and the whitelist check returned `201` instead of `409`. A
failing lab run is fixed by the port, never by stopping the lab. `start-control.sh`
now refuses to start when `LAB_API_PORT` is already taken.

**pytest verbosity trap**: `backend/pytest.ini` already sets `addopts = -q`;
passing another `-q` yields `-qq`, which suppresses the `N passed` summary line.
Use plain `pytest backend/tests` when you need the count.

If the Docker daemon or lab is not running, say so; do not invent runtime health.

## 7. Baseline

- `baseline-0005` (2026-11-17) is the Step 0 snapshot: migration 0005, 64 backend
  tests, lab 16 PASS + 1 NOTE + 0 FAIL. Report:
  `docs/reports/BASELINE_STEP0_ACCEPTANCE_2026-11-17.md`.
- Step 1 work starts from that tag. Use `git diff baseline-0005` to prove the
  change scope; do not rewrite the baseline commit.
- Current lab evidence is `docs/evidence/phase3/`; `phase1/`, `phase4/` and
  `datafix/` are historical snapshots of earlier migrations and test counts.
