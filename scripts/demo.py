"""Exercise two independently signed roles using a disposable database."""

import json
import time

from fastapi.testclient import TestClient

from app.client import SignedAgent
from app.config import Settings
from app.crypto import generate_keypair, new_secret
from app.main import create_app
from scripts.sample import sample


def enroll(client, admin, name, scope):
    private, public = generate_keypair()
    client.post(
        "/admin/agents",
        headers=admin,
        json={"agent_id": name, "public_key": public, "allowed_scopes": [scope]},
    ).raise_for_status()
    agent = SignedAgent(client, name, private)
    agent.open_session()
    agent.request_capability([scope]).raise_for_status()
    return agent


def demo():
    key = new_secret()
    admin = {"Authorization": "Bearer " + key}
    with TestClient(create_app(Settings(db_path=":memory:", bootstrap_admin_key=key))) as client:
        observer = enroll(client, admin, "collector", "observe:ingestion")
        planner = enroll(client, admin, "planner", "assess:ingestion")
        now = int(time.time())
        results = {}
        plan, ctx = sample(now)
        observer.observe(ctx.snapshot.model_dump()).raise_for_status()
        for name in ("economy", "standard"):
            selected = plan.model_copy(update={"profile": name})
            results[name] = planner.assess(selected.model_dump()).json()
        results["audit"] = client.get("/admin/audit/verify", headers=admin).json()
        return results


if __name__ == "__main__":
    print(json.dumps(demo(), indent=2))
