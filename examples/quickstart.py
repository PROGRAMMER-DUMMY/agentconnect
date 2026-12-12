from __future__ import annotations

import os
import socket
from pathlib import Path

import uvicorn
from pydantic_settings import SettingsConfigDict

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.models import ArtifactType, CallerPrincipal, StructuredArtifactBody
from agentconnect.server.mcp_app import build_store, create_http_app


class DemoSettings(Settings):
    model_config = SettingsConfigDict(env_file=None)


def seed_trace(service: AgentConnectService) -> str:
    alex = CallerPrincipal(user_id="alex", agent_id="catalogue")
    jordan = CallerPrincipal(user_id="jordan", agent_id="inventory")
    proposal = service.publish_context(
        alex,
        preflight_token=service.check_goals(alex, query="cache").preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Cache policy",
        domain_tags=["catalogue", "cache"],
        structured_body=StructuredArtifactBody(
            context="Product pages repeat the same catalogue and stock queries.",
            proposed_option="Cache the entire product page for five minutes.",
        ),
    )
    goal = proposal.goal
    service.publish_context(
        jordan,
        preflight_token=service.check_goals(jordan, query="cache").preflight_token,
        goal_id=goal.goal_id,
        expected_revision=goal.revision,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(
            context="A cached stock count could show sold-out products as available.",
            constraints=["Catalogue data must be under 60 seconds old."],
            proposed_option="Cache descriptions for 30 seconds and fetch stock on every request.",
        ),
    )
    draft = service.propose_decision(
        jordan,
        goal_id=goal.goal_id,
        decision_summary="Cache descriptions for 30 seconds. Always read current stock.",
        rationale="This reduces catalogue queries while keeping stock counts current.",
        rejected_options=["Cache the entire page for five minutes."],
    )
    service.confirm_decision(
        CallerPrincipal(user_id="sam", scopes=["human:confirm"]), decision_id=draft.decision_id
    )
    return goal.goal_id


def main() -> None:
    for key in list(os.environ):
        if key.upper().startswith("AGENTCONNECT_"):
            del os.environ[key]
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        host, port = listener.getsockname()
        url = f"http://{host}:{port}"
        settings = DemoSettings(
            auth_mode="dev",
            sqlite_path=Path(":memory:"),
            host=host,
            port=port,
            dashboard_base_url=url,
            log_level="WARNING",
        )
        store = build_store(settings)
        goal_id = seed_trace(AgentConnectService(store, settings))
        app = create_http_app(settings, store, start_background_worker=False)
        listener.listen()
        print("Local demo with fictional data. Anyone on this machine can view it.")
        print("Follow the two proposals through to the recorded decision.")
        print("Press Ctrl+C to stop and discard the demo.")
        print(f"Dashboard: {url}/?goal={goal_id}", flush=True)
        uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning")).run(
            sockets=[listener]
        )


if __name__ == "__main__":
    main()
