"""Agent-facing API: nonces, sessions, capability tokens and ingestion assessments."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from app.crypto import sha256_hex
from app.schemas import (
    CapabilityRequest,
    CapabilityResponse,
    CreateSessionRequest,
    InvokeRequest,
    InvokeResponse,
    NonceRequest,
    NonceResponse,
    ObserveRequest,
    Receipt,
    SessionResponse,
)
from app.security import (
    SignatureCheck,
    bearer_token,
    fingerprint,
    resolve_capability,
    verify_signed_request,
)
from app.state import AppState, get_state
from app.store import Agent
from engine.models import Context, Snapshot, canonical_json
from engine.report import sarif
from engine.signatures import raw_key

router = APIRouter(prefix="/v1", tags=["agent"])

StateDep = Annotated[AppState, Depends(get_state)]


def _parse[ModelT: BaseModel](model: type[ModelT], body: bytes) -> ModelT:
    try:
        return model.model_validate_json(body or b"{}")
    except ValidationError as exc:
        raise RequestValidationError(exc.errors(include_url=False)) from exc


def _require_agent(state: AppState, check: SignatureCheck, action: str) -> Agent:
    if check.authenticated and check.agent is not None:
        return check.agent
    state.store.audit(
        actor=check.agent_id or "anonymous",
        action=action,
        outcome="denied",
        detail={"reason": check.failure or "unauthenticated"},
        now=state.clock(),
    )
    # Deliberately generic: the audit log carries the precise reason.
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "request authentication failed")


@router.post("/nonces", response_model=NonceResponse)
def issue_nonce(payload: NonceRequest, state: StateDep) -> NonceResponse:
    """Issue a single-use, short-lived freshness nonce for the next signed request."""
    agent = state.store.get_agent(payload.agent_id)
    if agent is None or agent.status != "active":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "agent not eligible")
    issued = state.store.issue_nonce(
        payload.agent_id,
        state.clock(),
        state.settings.nonce_ttl_seconds,
        state.settings.max_outstanding_nonces,
    )
    if issued is None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many outstanding nonces")
    nonce, expires_at = issued
    return NonceResponse(nonce=nonce, expires_at=expires_at)


@router.post("/sessions", response_model=SessionResponse, status_code=status.HTTP_201_CREATED)
async def create_session(request: Request, state: StateDep) -> SessionResponse:
    body = await request.body()
    _parse(CreateSessionRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "session.create")
    session_id = state.store.create_session(agent.agent_id, state.clock())
    state.store.audit(
        actor=agent.agent_id,
        action="session.create",
        outcome="ok",
        detail={"session": fingerprint(session_id)},
        now=state.clock(),
    )
    return SessionResponse(session_id=session_id, agent_id=agent.agent_id)


@router.post(
    "/capabilities", response_model=CapabilityResponse, status_code=status.HTTP_201_CREATED
)
async def issue_capability(request: Request, state: StateDep) -> CapabilityResponse:
    """Mint a 30-second capability token limited to a subset of the agent's scopes."""
    body = await request.body()
    payload = _parse(CapabilityRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "capability.issue")
    now = state.clock()

    session = state.store.get_session(payload.session_id)
    if session is None or session.agent_id != agent.agent_id or session.revoked_at is not None:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={
                "reason": "session invalid or revoked",
                "session": fingerprint(payload.session_id),
            },
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, "session invalid or revoked")

    escalated = sorted(set(payload.scopes) - set(agent.allowed_scopes))
    if escalated:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={"reason": "scope escalation", "scopes": escalated},
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"scopes not permitted: {escalated}")

    ttl = state.settings.token_ttl_seconds
    token, expires_at = state.store.issue_token(
        session.session_id, agent.agent_id, payload.scopes, now, ttl
    )
    state.store.audit(
        actor=agent.agent_id,
        action="capability.issue",
        outcome="ok",
        detail={"token": fingerprint(token), "scopes": sorted(set(payload.scopes)), "ttl": ttl},
        now=now,
    )
    return CapabilityResponse(
        token=token, scopes=sorted(set(payload.scopes)), expires_at=expires_at, ttl_seconds=ttl
    )


def authorized(
    state: AppState, agent: Agent, bearer: str | None, session_id: str, action: str
) -> bool:
    grant = resolve_capability(state, bearer, agent.agent_id, session_id)
    if grant.status != "valid" or f"{action}:{state.engine.workspace.name}" not in (
        grant.scopes or []
    ):
        state.store.audit(
            actor=agent.agent_id,
            action=action,
            outcome="forbidden",
            detail={"reason": "inactive or insufficient grant"},
            now=state.clock(),
        )
        return False
    return True


def refuse(
    state: AppState, agent: Agent, action: str, status_code: int, reason: str
) -> JSONResponse:
    state.store.audit(
        actor=agent.agent_id,
        action=action,
        outcome="refused",
        detail={"reason": reason},
        now=state.clock(),
    )
    return JSONResponse({"detail": reason}, status_code=status_code)


@router.post("/observations", response_model=Receipt)
async def observe(request: Request, state: StateDep):
    body = await request.body()
    payload = _parse(ObserveRequest, body)
    bearer = bearer_token(request)
    agent = _require_agent(state, verify_signed_request(request, body, state, bearer), "observe")
    snapshot = payload.snapshot
    workspace = state.engine.workspace
    with state.store.decision_transaction() as cur:
        if not authorized(state, agent, bearer, payload.session_id, "observe"):
            return JSONResponse({"detail": "inactive or insufficient grant"}, status_code=403)
        now = state.clock()
        if (
            snapshot.revision != workspace.revision
            or not 0 <= int(now) - snapshot.observed_at <= 300
        ):
            return refuse(state, agent, "observe", 409, "stale timestamp or inventory revision")
        cur.execute(
            """INSERT INTO latest_snapshot(workspace,observed_at,actor,body) VALUES(?,?,?,?)
            ON CONFLICT(workspace) DO UPDATE SET observed_at=excluded.observed_at,
            actor=excluded.actor, body=excluded.body
            WHERE excluded.observed_at>latest_snapshot.observed_at""",
            (workspace.name, snapshot.observed_at, agent.agent_id, snapshot.model_dump_json()),
        )
        if cur.rowcount != 1:
            return refuse(state, agent, "observe", 409, "snapshot must advance time")
        digest = snapshot.digest()
        seq = state.store.audit(
            actor=agent.agent_id,
            action="observe",
            outcome="stored",
            detail={"snapshot": digest},
            now=now,
        )
        return Receipt(snapshot_id=digest, audit_seq=seq)


@router.post("/assessments", response_model=InvokeResponse)
async def assess(request: Request, state: StateDep):
    body = await request.body()
    payload = _parse(InvokeRequest, body)
    bearer = bearer_token(request)
    agent = _require_agent(state, verify_signed_request(request, body, state, bearer), "assess")
    workspace = state.engine.workspace
    with state.store.decision_transaction() as cur:
        if not authorized(state, agent, bearer, payload.session_id, "assess"):
            return JSONResponse({"detail": "inactive or insufficient grant"}, status_code=403)
        row = cur.execute(
            "SELECT actor,body FROM latest_snapshot WHERE workspace=?", (workspace.name,)
        ).fetchone()
        if not row:
            return refuse(state, agent, "assess", 409, "no observations")
        owner = state.store.get_agent(row["actor"])
        if (
            not owner
            or owner.status != "active"
            or f"observe:{workspace.name}" not in owner.allowed_scopes
            or raw_key(owner.public_key) == raw_key(agent.public_key)
        ):
            return refuse(state, agent, "assess", 403, "independent active observer required")
        snapshot = Snapshot.model_validate_json(row["body"])
        now = state.clock()
        decision = state.engine.evaluate(payload.plan, Context(snapshot=snapshot, now=int(now)))
        seq = state.store.audit(
            actor=agent.agent_id,
            action="assess",
            outcome=decision.verdict,
            detail={
                "snapshot": snapshot.digest(),
                "plan": sha256_hex(canonical_json(payload.plan.model_dump())),
                "risk": decision.risk_score,
                "rules": [h.rule_id for h in decision.rule_hits],
            },
            now=now,
        )
        result = InvokeResponse(
            audit_seq=seq,
            decision=decision,
            sarif=sarif("surge-envelope", [(str(seq), decision)]),
        )
        return JSONResponse(
            result.model_dump(mode="json"), status_code=200 if decision.verdict == "allow" else 403
        )
