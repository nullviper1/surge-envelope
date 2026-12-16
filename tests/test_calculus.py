"""Independent small-system oracle using a FIFO queue and discrete token credits."""

import json
from itertools import product

import pytest
from pydantic import ValidationError

from engine.calculus import compute
from engine.models import Collector, Feed
from engine.policy import PolicyEngine
from scripts.review import review
from scripts.sample import sample


def simulate(feeds, rate, latency):
    # In this grid bursts finish by t=5 and service starts by t=4.
    if rate < sum(f.sustained_eps for f in feeds):
        return None, None
    credits = [f.burst_events for f in feeds]
    arrivals = []
    for t in range(1, 13):
        for i, f in enumerate(feeds):
            used = min(credits[i], f.peak_eps - f.sustained_eps)
            credits[i] -= used
            arrivals.extend([t] * (used + f.sustained_eps))
    cursor = 0
    depth = lag = seen = 0
    for tick in range(1, 100):
        while seen < len(arrivals) and arrivals[seen] == tick:
            seen += 1
        if tick > latency:
            for _ in range(min(seen - cursor, rate)):
                lag = max(lag, tick - arrivals[cursor])
                cursor += 1
        depth = max(depth, seen - cursor)
        if cursor == len(arrivals):
            break
    assert cursor == len(arrivals)
    return depth, lag


def test_discrete_oracle():
    kinds = [(1, 1, 0), (1, 2, 5), (1, 4, 2), (2, 3, 0), (2, 4, 5), (2, 5, 4)]
    checks = 0
    for pair in product(kinds, repeat=2):
        feeds = [
            Feed(name=f"feed{i}", sustained_eps=r, peak_eps=p, burst_events=b)
            for i, (r, p, b) in enumerate(pair)
        ]
        for latency in range(4):
            expected = {c: simulate(feeds, c, latency) for c in range(1, 11)}
            for buffer, deadline in product((0, 4, 12, 24), (0, 1, 3, 7)):
                minimum = next(
                    (
                        c
                        for c, (q, d) in expected.items()
                        if q is not None and q <= buffer and d <= deadline
                    ),
                    None,
                )
                for c in expected:
                    profile = Collector(
                        name="test", drain_eps=c, buffer_events=buffer, latency_s=latency, fifo=True
                    )
                    result = compute(feeds, profile, deadline)
                    assert (result.backlog_events, result.delay_s) == expected[c]
                    assert result.minimum_drain_eps == minimum
                    checks += 1
    assert checks == 23040


def assess(case):
    return PolicyEngine().evaluate(*sample(1000, case))


def test_coincident_bursts():
    d = assess("economy")
    assert d.capacity.backlog_events == 1450
    assert d.capacity.delay_s == 8
    assert d.capacity.minimum_drain_eps == 250
    assert d.capacity.backlog_window_s == 5
    assert d.risk_score == 35
    assert {r.rule_id for r in d.rule_hits} == {"R4", "R5"}


def test_latency_floor():
    assert assess("undersized").capacity.minimum_drain_eps is None
    assert assess("deadline").capacity.minimum_drain_eps == 260


def test_long_burst_does_not_require_simulation():
    f = Feed(name="bulk", sustained_eps=1, peak_eps=2, burst_events=100000000)
    c = Collector(name="profile", drain_eps=1, latency_s=0, buffer_events=10, fifo=True)
    result = compute([f], c, 1)
    assert result.backlog_events == 100000000
    assert result.windows_checked <= 4
    assert result.minimum_drain_eps == 2


@pytest.mark.parametrize(
    ("case", "rule"),
    [
        ("unknown", "R1"),
        ("nonfifo", "R1"),
        ("inverted", "R2"),
        ("unlisted", "R2"),
        ("unstable", "R3"),
        ("undersized", "R4"),
        ("deadline", "R5"),
    ],
)
def test_rule(case, rule):
    d = assess(case)
    assert d.verdict == "deny"
    assert [hit.rule_id for hit in d.rule_hits] == [rule]
    if rule in {"R1", "R2"}:
        assert d.capacity is None


@pytest.mark.parametrize("bad", [True, -1, 0, 1.2, "20", 1000001])
def test_invalid_rate(bad):
    with pytest.raises(ValidationError):
        Feed(name="audit", sustained_eps=bad, peak_eps=1, burst_events=0)


def test_ci_review(tmp_path, capsys):
    path = tmp_path / "review.json"
    for case, code in [("standard", 0), ("economy", 1)]:
        plan, ctx = sample(1000, case)
        path.write_text(
            json.dumps({"snapshot": ctx.snapshot.model_dump(), "plan": plan.model_dump()})
        )
        assert review(path, 1000) == code
        items = json.loads(capsys.readouterr().out)["runs"][0]["results"]
        if code:
            assert items[0]["properties"]["capacity"]["minimum_drain_eps"] == 250
    path.write_text("broken")
    assert review(path, 1000) == 2
