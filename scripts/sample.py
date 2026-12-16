"""Synthetic rate contracts. Independent labels describe the intended policy."""

from pathlib import Path

from engine.models import BenchmarkDataset, Case, Context, Plan, Snapshot

CASES = [
    ("standard", "Identity and audit feeds exactly meet depth and deadline.", "allow"),
    ("equal", "Sustained throughput equals service with room for accumulated bursts.", "allow"),
    ("no-lag", "Immediate service at combined peak with no outstanding events.", "allow"),
    ("steady", "No burst allowance on either feed.", "allow"),
    ("fraction", "Burst ends between integer sampling boundaries.", "allow"),
    ("late", "Collector idle period fits an enlarged queue and delivery SLA.", "allow"),
    ("fresh", "Inclusive 300-second evidence lifetime.", "allow"),
    ("flat", "Constant-rate feeds with peak equal to sustained.", "allow"),
    ("economy", "Economy tier meets average traffic but misses both limits.", "block"),
    ("undersized", "Capacity is one event below the required buffer.", "block"),
    ("deadline", "Deadline is one second below the delay bound.", "block"),
    ("unstable", "Combined sustained ingress exceeds service by one event per second.", "block"),
    ("stale", "Evidence lifetime exceeded by a second.", "block"),
    ("unknown", "Missing burst contract on a directory source.", "block"),
    ("nonfifo", "Priority scheduling violates the FIFO assumption.", "block"),
    ("gap", "Signed feed coverage is incomplete.", "block"),
    ("duplicate", "Two rows describe the same identity feed.", "block"),
    ("inverted", "Peak rate is lower than committed sustained rate.", "block"),
    ("unlisted", "Planner selects a collector outside the inventory.", "block"),
    ("binding", "Planner submits a stale snapshot digest.", "block"),
]


def sample(now, kind="standard"):
    if kind not in {row[0] for row in CASES}:
        raise ValueError(kind)
    a = dict(name="identity", sustained_eps=100, peak_eps=500, burst_events=800)
    b = dict(name="audit", sustained_eps=50, peak_eps=150, burst_events=500)
    current = dict(name="standard", drain_eps=250, latency_s=2, buffer_events=1300, fifo=True)
    economy = {**current, "name": "economy", "drain_eps": 200}
    deadline = 6
    if kind == "equal":
        current.update(drain_eps=150, buffer_events=1600)
        deadline = 11
    elif kind == "no-lag":
        current.update(drain_eps=650, latency_s=0, buffer_events=0)
        deadline = 0
    elif kind == "steady":
        a["burst_events"] = b["burst_events"] = 0
    elif kind == "fraction":
        a["burst_events"] = 675
    elif kind == "late":
        current.update(latency_s=60, buffer_events=10300)
        deadline = 64
    elif kind == "flat":
        a["peak_eps"] = 100
        b["peak_eps"] = 50
    elif kind == "undersized":
        current["buffer_events"] = 1299
    elif kind == "deadline":
        deadline = 5
    elif kind == "unstable":
        current["drain_eps"] = 149
    elif kind == "unknown":
        a.pop("burst_events")
    elif kind == "nonfifo":
        current["fifo"] = False
    elif kind == "duplicate":
        b["name"] = "identity"
    elif kind == "inverted":
        a["peak_eps"] = 99
    age = {"fresh": 300, "stale": 301}.get(kind, 0)
    s = Snapshot(
        revision=1,
        observed_at=now - age,
        complete=kind != "gap",
        feeds=[a, b],
        profiles=[current, economy],
        deadline_s=deadline,
    )
    profile = kind if kind in {"economy", "unlisted"} else "standard"
    plan = Plan(snapshot_id="0" * 64 if kind == "binding" else s.digest(), profile=profile)
    return plan, Context(now=now, snapshot=s)


if __name__ == "__main__":
    cases = []
    for kind, description, label in CASES:
        plan, ctx = sample(1797408000, kind)
        cases.append(Case(id=kind, description=description, label=label, request=plan, context=ctx))
    target = Path(__file__).resolve().parents[1] / "fixtures" / "benchmark_data.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(
        BenchmarkDataset(cases=cases).model_dump_json(indent=2) + "\n", encoding="utf-8"
    )
