"""Exact bounds for integer-second arrival and service envelopes."""

from engine.models import Capacity, Collector, Feed


def ceil_div(num: int, den: int) -> int:
    return -(-num // den)


def compute(feeds: list[Feed], collector: Collector, deadline: int) -> Capacity:
    """Requires complete, validated FIFO evidence. No simulation horizon."""
    rate = collector.drain_eps
    latency = collector.latency_s
    buffer = collector.buffer_events
    sustained = sum(f.sustained_eps for f in feeds)
    stable = rate >= sustained
    # Between breakpoints, both vertical and unrounded horizontal gaps are affine.
    points = {0, 1, latency, latency + 1}
    for f in feeds:
        slope = f.peak_eps - f.sustained_eps
        if slope:
            cross = f.burst_events // slope
            points.update([cross, cross + 1])

    # To meet a limit, solve both service inequalities for integer rate at
    # every endpoint. Zero service time with positive demand is infeasible.
    feasible = True
    minimum = sustained
    backlog = delay = 0
    queue_window = delay_window = 0
    for t in sorted(points):
        arrivals = sum(min(f.peak_eps * t, f.sustained_eps * t + f.burst_events) for f in feeds)
        drain_time = max(0, t - latency)
        for demand, seconds in [
            (arrivals - buffer, drain_time),
            (arrivals, t + deadline - latency),
        ]:
            if demand > 0:
                if seconds <= 0:
                    feasible = False
                else:
                    minimum = max(minimum, ceil_div(demand, seconds))
        if stable:
            pending = arrivals - rate * drain_time
            if pending > backlog:
                backlog, queue_window = pending, t
            if arrivals:
                wait = latency + ceil_div(arrivals, rate) - t
                if wait > delay:
                    delay, delay_window = wait, t
    return Capacity(
        sustained_eps=sustained,
        stable=stable,
        backlog_events=backlog if stable else None,
        backlog_window_s=queue_window if stable else None,
        delay_s=delay if stable else None,
        delay_window_s=delay_window if stable else None,
        minimum_drain_eps=minimum if feasible else None,
        windows_checked=len(points),
    )
