"""Reject incomplete or unsupported load contracts before computing bounds."""

from engine.calculus import compute
from engine.models import Context, Decision, Plan, RuleHit, Workspace

RULES = {
    "R1": (
        "Evidence",
        25,
        "Require a fresh complete inventory, bound digest, deadline, FIFO service and numeric envelopes.",
    ),
    "R2": (
        "Configuration",
        15,
        "Require unique source and profile IDs, a known profile and peak >= sustained rate.",
    ),
    "R3": (
        "Unbounded queue",
        25,
        "Combined sustained rate exceeds guaranteed service. No finite backlog or delay bound.",
    ),
    "R4": ("Buffer shortfall", 20, "Backlog bound exceeds configured event slots."),
    "R5": ("Late delivery", 15, "FIFO delay bound exceeds the signed deadline."),
}


class PolicyEngine:
    version = "1.0"
    workspace = Workspace()

    def evaluate(self, request: Plan, ctx: Context) -> Decision:
        s = ctx.snapshot
        faults = set()
        profiles = {p.name: p for p in s.profiles}
        selected = profiles.get(request.profile)
        if (
            request.snapshot_id != s.digest()
            or s.revision != self.workspace.revision
            or not 0 <= ctx.now - s.observed_at <= 300
            or s.complete is not True
            or s.deadline_s is None
        ):
            faults.add("R1")
        if (
            len(profiles) != len(s.profiles)
            or selected is None
            or len({f.name for f in s.feeds}) != len(s.feeds)
        ):
            faults.add("R2")
        for feed in s.feeds:
            if None in (feed.burst_events, feed.peak_eps, feed.sustained_eps):
                faults.add("R1")
            elif feed.peak_eps < feed.sustained_eps:
                faults.add("R2")
        if selected and (
            selected.fifo is not True
            or None in (selected.drain_eps, selected.latency_s, selected.buffer_events)
        ):
            faults.add("R1")
        capacity = None
        if not faults:
            capacity = compute(s.feeds, selected, s.deadline_s)
            if not capacity.stable:
                faults.add("R3")
            else:
                if capacity.backlog_events > selected.buffer_events:
                    faults.add("R4")
                if capacity.delay_s > s.deadline_s:
                    faults.add("R5")
        hits = [
            RuleHit(rule_id=k, title=t, weight=w, reason=r)
            for k, (t, w, r) in RULES.items()
            if k in faults
        ]
        return Decision(
            verdict="deny" if hits else "allow",
            risk_score=sum(h.weight for h in hits),
            rule_hits=hits,
            policy_version=self.version,
            capacity=capacity,
        )
