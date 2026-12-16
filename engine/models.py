import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

NonceStatus = Literal["fresh", "expired", "unknown", "replayed", "unchecked"]
TokenStatus = Literal["valid", "invalid", "expired", "revoked"]


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class Workspace(Strict):
    name: str = "ingestion"
    revision: int = 1


Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{1,39}$")]
Rate = Annotated[int, Field(ge=1, le=1000000)]


class Feed(Strict):
    name: Name
    sustained_eps: Rate | None = None
    peak_eps: Rate | None = None
    burst_events: int | None = Field(None, ge=0, le=100000000)


class Collector(Strict):
    name: Name
    drain_eps: int | None = Field(None, ge=1, le=32000000)
    latency_s: int | None = Field(None, ge=0, le=86400)
    buffer_events: int | None = Field(None, ge=0, le=10**12)
    fifo: bool | None = None


class Snapshot(Strict):
    revision: int = Field(ge=1)
    observed_at: int = Field(ge=0, le=2**63 - 1)
    complete: bool | None = None
    feeds: list[Feed] = Field(min_length=1, max_length=32)
    profiles: list[Collector] = Field(min_length=1, max_length=8)
    deadline_s: int | None = Field(None, ge=0, le=86400)

    def digest(self) -> str:
        import hashlib

        return hashlib.sha256(canonical_json(self.model_dump())).hexdigest()


class Plan(Strict):
    snapshot_id: Digest
    profile: Name


class Capacity(Strict):
    sustained_eps: int
    stable: bool
    backlog_events: int | None
    backlog_window_s: int | None
    delay_s: int | None
    delay_window_s: int | None
    minimum_drain_eps: int | None
    windows_checked: int


class Context(Strict):
    now: int = Field(ge=0)
    snapshot: Snapshot


class RuleHit(Strict):
    rule_id: str
    title: str
    weight: int
    reason: str


class Decision(Strict):
    verdict: Literal["allow", "deny"]
    risk_score: int = Field(ge=0, le=100)
    rule_hits: list[RuleHit]
    policy_version: str
    capacity: Capacity | None


class Case(Strict):
    id: str
    description: str
    request: Plan
    context: Context
    label: Literal["allow", "block"]


class BenchmarkDataset(Strict):
    cases: list[Case] = Field(min_length=20, max_length=20)
