# Surge Envelope

Can a security telemetry collector absorb coincident bursts without overflowing its queue or missing its delivery deadline? Surge Envelope evaluates signed arrival and service guarantees before a collector deployment. It returns backlog and delay bounds, the windows that produce them, and the minimum service rate for a fixed buffer and deadline.

**Run `python -m scripts.demo`** after installing the development requirements. A disposable database and two signing identities review the same identity and audit feeds against two profiles. Together the feeds sustain 150 events per second. The collector has two seconds of service latency, a 1,300-event buffer and a six-second deadline.

| Profile | Guaranteed events/s | Backlog bound | Delay bound | Decision |
| --- | ---: | ---: | ---: | --- |
| Economy | 200 | 1,450 | 8 s | Deny |
| Standard | 250 | 1,300 | 6 s | Allow |

The required minimum is 250 events per second. Shrinking the buffer to 1,299 events makes both profiles infeasible at any service rate because 1,300 events can arrive before service begins.

### Why this project

[OpenTelemetry's resiliency guidance](https://opentelemetry.io/docs/collector/resiliency/) describes queue exhaustion and data loss. [Microsoft's SOC research](https://www.microsoft.com/en-us/security/blog/2026/02/17/unify-now-or-pay-later-new-research-exposes-the-operational-cost-of-a-fragmented-soc/) highlights the operational cost of fragmented tooling. [YC's interest in air-gapped infrastructure](https://www.ycombinator.com/rfs) informed the local design. The planner needs only contracts and never reads log bodies.

[Receipt Delta](https://github.com/nullviper1/receipt-delta) reconciles delivered records, [Chronology Gate](https://github.com/nullviper1/chronology-gate) establishes event order and [Retention Loom](https://github.com/nullviper1/retention-loom) groups records for storage. None sizes a collector for simultaneous bursts before deployment.

## Architecture

```mermaid
flowchart LR
  A[Trusted client] -->|Ed25519 signed JSON| G[FastAPI]
  O[Operator] -->|Role key| G
  G -->|Consume nonce and resolve grant| S[(SQLite WAL)]
  G --> P[Deterministic policy]
  P --> D[Decision and reasons]
  D -->|Audit| S
  D --> A
  B[Offline fixtures] --> P
  B --> R[JSON and SARIF]
```

```mermaid
stateDiagram-v2
    [*] --> Registered
    Registered --> Session: fresh signed request
    Session --> Grant: scope subset
    Grant --> Decision: fresh signed request
    Grant --> Expired: TTL reached
    Grant --> Revoked: session or agent revoked
    Decision --> Grant: grant still live
    Expired --> [*]
    Revoked --> [*]
```

## Quickstart

Use Python 3.12 in a fresh virtual environment. Run from the repository root.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
python scripts/evaluate.py
export SENTINEL_BOOTSTRAP_ADMIN_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn app.main:build_default_app --factory --no-access-log
```

PowerShell users can activate with `.venv\Scripts\Activate.ps1` and set the key with
`$env:SENTINEL_BOOTSTRAP_ADMIN_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"`.
Alternatively run `docker compose up --build` after setting the key. Keep it stable in a secret manager across restarts. Changing it replaces the bootstrap credential. Use a separate database and signing keys per deployment.

Check `GET /healthz` and browse [local API docs](http://127.0.0.1:8000/docs). See [the integration tests](tests/test_gateway.py) for a runnable signed client and [the SQLite DDL](app/store.py) for storage contracts.

## Integration

1. An admin sends a bearer key to `POST /admin/agents` with agent_id, public_key (base64 raw Ed25519) and allowed_scopes. Use `POST /admin/principals` to mint a read-only auditor key.
2. For each signed POST, get a new nonce from `POST /v1/nonces` with agent_id. Set X-Agent-Id, X-Nonce and X-Signature (base64). Sign the exact serialized bytes using [canonical_message](app/crypto.py). This binds the service context, verb, path, agent, nonce, body hash and optional bearer hash.
3. POST an empty JSON object to `/v1/sessions`, then session_id and scopes to `/v1/capabilities`. Both calls require signatures. Use the returned token as bearer on each decision. Default nonce lifetime is 60 seconds. Grants last 30 seconds.
4. With `observe:ingestion`, POST `session_id` and `snapshot` to `/v1/observations` with revision 1 and strictly increasing Unix timestamps in seconds. Snapshots expire after 300 seconds. A separate signing key with `assess:ingestion` posts `session_id` and `plan` containing the returned `snapshot_id` and selected `profile` to `/v1/assessments`. Require HTTP 200 and an explicit allow. See [the demo](scripts/demo.py).
5. POST `/admin/agents/{agent_id}/revoke` or `/admin/sessions/{session_id}/revoke` to invalidate grants. Inspect `GET /admin/audit` and `GET /admin/audit/verify` with an auditor or admin key.

## Policy

| Control | Weight | Denial condition |
| --- | ---: | --- |
| R1 | 25 | Digest or revision mismatch, future or stale snapshot, incomplete coverage, missing numeric evidence or unconfirmed FIFO service |
| R2 | 15 | Duplicate identifiers, unknown selected profile or peak below sustained rate |
| R3 | 25 | Combined sustained rate exceeds guaranteed processing capacity |
| R4 | 20 | Worst-case queue depth exceeds available event slots |
| R5 | 15 | Worst-case delay exceeds the delivery deadline |

Each hit adds its weight once. Any hit denies. R1 or R2 suppress calculations. For R3, finite backlog and delay bounds are unavailable and R4 and R5 are skipped. A null minimum rate inside a capacity result means that increasing service rate alone cannot satisfy both limits. Schema violations return 422.

### Calculation

The [implementation](engine/calculus.py) applies [deterministic network calculus](https://leboudec.github.io/netcal/) in whole-second slots. For every window of t seconds, a feed with peak p, sustained rate r and burst credit b contributes at most `min(p × t, r × t + b)` events. Sum these limits to get A(t). A FIFO collector guarantees a service curve `S(t) = C × max(0, t − L)` with service rate C and latency L.

* The backlog bound is the maximum of `A(t) − S(t)` over nonnegative integer windows.
* The delay bound is the largest nonnegative `L + ceil(A(t) / C) − t` for positive windows.
* To size the collector, solve `A(t) ≤ buffer + S(t)` and `A(t) ≤ S(t + deadline)` for C. Take the largest required whole-number rate, including the sustained floor.

The curves are piecewise linear. The engine evaluates adjacent integer windows around each change in slope, plus 0, 1, L and L+1. Beyond the final change, a stable queue cannot increase its bound. At most 68 windows are needed for 32 feeds. The [reference tests](tests/test_calculus.py) independently simulate a FIFO queue under simultaneous maximum arrivals across 23,040 small configurations. Regenerate fixtures with `python -m scripts.sample`.

### Operating assumptions

Use guaranteed limits for every window. A measured average alone is insufficient. The queue starts empty, arrivals precede service in each slot, and the buffer measures outstanding events after that slot's service. Events must consume comparable processing work. Subsecond buffer pressure, admission before service, variable message sizes, batching, shared workers and retry overhead need separate allowances. If the backlog bound exceeds capacity, the calculated delay assumes a hypothetical lossless queue. These are conditional planning bounds.

### CI review for a trusted artifact

Run `python -m scripts.review review.json > review.sarif` on a JSON object containing `snapshot` and `plan` as defined in [engine/models.py](engine/models.py). The CLI accepts up to 64 KiB and exits 0 for allow, 1 for deny and 2 for invalid input. It trusts the local file and clock. Use the API for signed review and audit history.

## Threat model and deployment limits

| Risk | Control | Residual responsibility |
| --- | --- | --- |
| Replay or modification | Signature verification before atomic nonce consumption | Terminate TLS and protect client signing keys |
| Grant misuse | Live database checks on decisions | Isolate admin endpoints and limit nonce requests at ingress |
| Audit edits | SHA-256 chain over event details | Anchor the head externally to detect truncation or complete rewrites |
| Underestimated bursts or missing feeds | Require peak, sustained and burst limits with complete inventory | Review source contracts and account for retries |
| Inflated service rate | Bind the selected profile to independently signed evidence | Measure guaranteed service under contention |
| Long disruption or non-FIFO behavior | Model latency and reject unsupported scheduling | Confirm the service guarantee holds during maintenance and failover |

Run a single instance on local persistent storage. Restrict file access, cap request size, protect docs, enforce rate limits, plan retention and exercise restore before deployment. A lost SQLite volume loses grants and audit continuity. This build has local functional tests only. Load, disaster recovery, container runtime and independent security review remain release gates.

## Measured regression benchmark

Windows, CPython 3.12.16. 38 tests passed. Positive means block. The runner scores 20 distinct synthetic cases once and times 100 passes over the already parsed inputs after warmup. Nearest-rank p95 is in microseconds and excludes signing, database, HTTP, parsing and report I/O. Repeated timings add no labels. These results establish regression behavior on a small curated corpus only.

```json
{
  "cases": 20,
  "tp": 12,
  "fp": 0,
  "tn": 8,
  "fn": 0,
  "precision": 1.0,
  "recall": 1.0,
  "f1": 1.0,
  "samples": 2000,
  "p95_us": 59.0
}
```

The runner writes metrics.json, decisions.json and benchmark.sarif under reports/. A fixture mismatch returns a nonzero exit code. Expected fixture blocks are successful regressions. CI also runs Ruff, Bandit, pytest and a container build on pushes and pull requests.
