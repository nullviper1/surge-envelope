"""Local review for a trusted CI artifact. Prints SARIF on valid input."""

import argparse
import json
import sys
import time
from pathlib import Path

from pydantic import ValidationError

from engine.models import Context, Plan, Snapshot, Strict
from engine.policy import PolicyEngine
from engine.report import sarif


class Review(Strict):
    snapshot: Snapshot
    plan: Plan


def review(path: Path, now: int) -> int:
    try:
        with path.open("rb") as source:
            data = source.read(65537)
        if len(data) > 65536:
            raise ValueError("size limit")
        item = Review.model_validate_json(data)
    except (OSError, ValidationError, ValueError):
        print("Invalid or unreadable review artifact (64 KiB maximum)", file=sys.stderr)
        return 2
    result = PolicyEngine().evaluate(item.plan, Context(now=now, snapshot=item.snapshot))
    print(json.dumps(sarif("surge-envelope", [("release", result)])))
    return int(result.verdict == "deny")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    raise SystemExit(review(parser.parse_args().artifact, int(time.time())))
