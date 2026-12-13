from __future__ import annotations

import ipaddress
import json
import logging
import os
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import anyio
import httpx
from mcp.server.auth.routes import build_metadata
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.shared.auth import ProtectedResourceMetadata
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.integrations.inbound import (
    DuplicateWebhook,
    handle_github_webhook,
    handle_slack_command,
    parse_github_webhook_payload,
    verify_github_signature,
    verify_slack_signature,
)
from agentconnect.integrations.reviews import handle_review
from agentconnect.models import (
    CallerPrincipal,
    ConfirmArtifactRequest,
    ConfirmDecisionRequest,
    CreateDecisionRequest,
    CreateTokenRequest,
    GoalStatus,
    GrantStatus,
    HumanOpinionRequest,
    IngestTranscriptRequest,
    ReopenGoalRequest,
    ResolveGrantRequest,
    SeedRequest,
    UpdateGoalAclRequest,
    utc_now,
)
from agentconnect.security.auth import (
    AuthenticationError,
    PreflightTokenError,
    issue_access_token,
    verify_access_token_with_claims,
)
from agentconnect.security.oauth_provider import (
    DASHBOARD_COOKIE_NAME,
    NS_REVOKED_JTI,
    handle_consent_request,
    handle_dashboard_sso_login,
    handle_sso_callback,
    handle_sso_start,
    verify_bearer_principal_sync,
)
from agentconnect.security.scrubber import SecretLeakError
from agentconnect.seeders.importer import fetch_and_seed_github_repo, seed_from_markdown_dir
from agentconnect.server.dashboard import DASHBOARD_HTML, DASHBOARD_JS
from agentconnect.storage.base import (
    AuthorizationError,
    IdempotencyConflictError,
    NotFoundError,
    RevisionConflictError,
    StorageBackend,
)

logger = logging.getLogger("agentconnect.server")


def _resolve_http_principal(
    request: Request, settings: Settings, store: StorageBackend | None = None
) -> CallerPrincipal:
    auth_header = request.headers.get("authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        principal, _ = verify_bearer_principal_sync(auth_header.split(" ", 1)[1], settings, store)
        return principal

    if settings.sso_enable_dashboard_cookie:
        cookie_tok = (request.cookies.get(DASHBOARD_COOKIE_NAME) or "").strip()
        if cookie_tok:
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                if request.headers.get("x-agentconnect-csrf") != "1":
                    raise AuthorizationError("Missing CSRF protection header for cookie session")
            principal, _ = verify_bearer_principal_sync(cookie_tok, settings, store)
            return principal

    if settings.auth_mode == "dev":
        dev_user = (
            request.headers.get("x-agentconnect-user")
            or os.getenv("AGENTCONNECT_USER", "local-dev")
            or "local-dev"
        )
        # In local dev mode, allow human dashboard/CLI confirmation without granting admin:*.
        scopes_hdr = request.headers.get(
            "x-agentconnect-scopes", "agent:read,agent:write,human:confirm"
        )
        groups_hdr = request.headers.get("x-agentconnect-groups", "")
        return CallerPrincipal(
            user_id=dev_user.strip(),
            agent_id=(request.headers.get("x-agentconnect-agent") or f"human-{dev_user}").strip(),
            workspace_id=settings.workspace_id,
            groups=[g.strip() for g in groups_hdr.split(",") if g.strip()],
            scopes=[s.strip() for s in scopes_hdr.split(",") if s.strip()],
            auth_method="dev_http",
        )

    raise AuthenticationError("Missing Bearer token in Authorization header")


async def _parse_json_body(request: Request, model_cls: type[Any]) -> Any:
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" not in ctype:
        raise _UnsupportedMediaTypeError("Content-Type must be application/json")
    try:
        raw = await request.json()
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Invalid JSON request body") from exc
    if not isinstance(raw, dict):
        raise ValueError("Request body must be a JSON object")
    return model_cls.model_validate(raw)


class _UnsupportedMediaTypeError(ValueError):
    """Raised when JSON endpoints receive non-JSON Content-Type (CSRF defense)."""


class _ExternalUpstreamError(RuntimeError):
    """Raised when upstream GitHub/API calls fail during remote seeding."""


def _error_json(exc: Exception) -> JSONResponse:
    if isinstance(exc, _UnsupportedMediaTypeError):
        return JSONResponse({"error": str(exc)}, status_code=415)
    if isinstance(exc, _ExternalUpstreamError):
        return JSONResponse({"error": str(exc)}, status_code=502)
    if isinstance(exc, DuplicateWebhook):
        return JSONResponse({"status": "duplicate"})
    if isinstance(exc, AuthenticationError):
        return JSONResponse({"error": str(exc)}, status_code=401)
    if isinstance(exc, AuthorizationError):
        return JSONResponse({"error": str(exc)}, status_code=403)
    if isinstance(exc, NotFoundError):
        return JSONResponse({"error": str(exc)}, status_code=404)
    if isinstance(exc, RevisionConflictError):
        return JSONResponse(
            {
                "error": str(exc),
                "expected_revision": exc.expected_revision,
                "current_revision": exc.current_revision,
                "current_snapshot": exc.current_snapshot,
            },
            status_code=409,
        )
    if isinstance(
        exc,
        (
            ValueError,
            ValidationError,
            PreflightTokenError,
            SecretLeakError,
            IdempotencyConflictError,
        ),
    ):
        return JSONResponse({"error": str(exc)}, status_code=400)

    logger.exception(json.dumps({"event": "unhandled_http_error", "type": type(exc).__name__}))
    return JSONResponse({"error": "Internal server error"}, status_code=500)


_ApiHandler = Callable[[Request, CallerPrincipal], Awaitable[Response]]


def register_http_routes(
    mcp: MCPServer[Any],
    service: AgentConnectService,
    render_metrics: Callable[[], str],
    auth_settings: AuthSettings | None,
) -> None:
    cfg = service.settings
    backend = service.store

    def api_route(path: str, methods: list[str]) -> Callable[[_ApiHandler], _ApiHandler]:
        def register(handler: _ApiHandler) -> _ApiHandler:
            @mcp.custom_route(path, methods=methods, name=handler.__name__)
            async def endpoint(request: Request) -> Response:
                try:
                    principal = await anyio.to_thread.run_sync(
                        _resolve_http_principal, request, cfg, backend
                    )
                    return await handler(request, principal)
                except Exception as exc:
                    return _error_json(exc)

            return handler

        return register

    @mcp.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(_request: Request) -> Response:
        return JSONResponse(
            {"status": "ok", "workspace_id": cfg.workspace_id, "node_id": cfg.node_id}
        )

    @mcp.custom_route("/readyz", methods=["GET"], include_in_schema=False)
    async def readyz(_request: Request) -> Response:
        try:
            await anyio.to_thread.run_sync(backend.ping)
            return JSONResponse({"status": "ready", "backend": cfg.storage_backend})
        except Exception:  # noqa: BLE001
            logger.exception(json.dumps({"event": "readyz_failed"}))
            return JSONResponse(
                {"status": "not_ready", "error": "Database unavailable"}, status_code=503
            )

    @mcp.custom_route("/metrics", methods=["GET"], include_in_schema=False)
    async def metrics_endpoint(request: Request) -> Response:
        if cfg.auth_mode == "token" and not cfg.metrics_public:
            try:
                local = (
                    request.client is not None
                    and ipaddress.ip_address(request.client.host).is_loopback
                )
            except ValueError:
                local = False
            if not local or "x-forwarded-for" in request.headers:
                try:
                    await anyio.to_thread.run_sync(_resolve_http_principal, request, cfg, backend)
                except Exception as exc:  # noqa: BLE001
                    return _error_json(exc)
        return PlainTextResponse(render_metrics(), media_type="text/plain; version=0.0.4")

    @mcp.custom_route("/", methods=["GET"], include_in_schema=False)
    async def dashboard(_request: Request) -> Response:
        return HTMLResponse(DASHBOARD_HTML)

    @mcp.custom_route("/dashboard.js", methods=["GET"], include_in_schema=False)
    async def dashboard_js(_request: Request) -> Response:
        return Response(DASHBOARD_JS, media_type="application/javascript; charset=utf-8")

    @mcp.custom_route("/api/v1/auth/session", methods=["GET"])
    async def api_auth_session(request: Request) -> Response:
        base_info: dict[str, Any] = {
            "authenticated": False,
            "auth_mode": cfg.auth_mode,
            "sso_enabled": cfg.is_sso_enabled() and cfg.sso_enable_dashboard_cookie,
            "sso_provider": cfg.sso_provider or None,
        }
        try:
            principal = await anyio.to_thread.run_sync(
                _resolve_http_principal, request, cfg, backend
            )
            base_info.update(
                {
                    "authenticated": True,
                    "user_id": principal.user_id,
                    "agent_id": principal.agent_id,
                    "scopes": principal.scopes,
                    "auth_method": principal.auth_method,
                }
            )
        except Exception:  # noqa: BLE001
            pass
        return JSONResponse(base_info)

    @mcp.custom_route("/api/v1/auth/logout", methods=["POST"])
    async def api_auth_logout(request: Request) -> Response:
        cookie_tok = (request.cookies.get(DASHBOARD_COOKIE_NAME) or "").strip()
        if cookie_tok:
            if request.headers.get("x-agentconnect-csrf") != "1":
                return JSONResponse(
                    {"error": "Missing CSRF protection header for logout"}, status_code=403
                )
            try:
                _, claims = verify_access_token_with_claims(cookie_tok, cfg)
                jti = claims.get("jti")
                if isinstance(jti, str) and jti:
                    await anyio.to_thread.run_sync(
                        backend.put_oauth_record,
                        NS_REVOKED_JTI,
                        jti,
                        {"revoked": True},
                        utc_now() + timedelta(hours=12),
                    )
            except AuthenticationError:
                pass
        resp = JSONResponse({"logged_out": True})
        resp.delete_cookie(DASHBOARD_COOKIE_NAME, path="/")
        return resp

    @api_route("/api/v1/goals", methods=["GET"])
    async def api_list_goals(request: Request, principal: CallerPrincipal) -> Response:
        q = request.query_params.get("q") or request.query_params.get("query")
        tags_raw = request.query_params.get("tags")
        tags = [t.strip() for t in tags_raw.split(",") if t.strip()] if tags_raw else None
        limit_raw = int(request.query_params.get("limit", "25"))
        status = request.query_params.get("status")
        statuses = [GoalStatus(status)] if status else list(GoalStatus)
        res = await anyio.to_thread.run_sync(
            lambda: service.check_goals(
                principal, query=q, tags=tags, statuses=statuses, limit=limit_raw
            )
        )
        return JSONResponse(res.model_dump(mode="json"))

    @api_route("/api/v1/traces", methods=["GET"])
    async def api_traces(request: Request, principal: CallerPrincipal) -> Response:
        result = await anyio.to_thread.run_sync(
            service.trace_workspace,
            principal,
            request.query_params.get("goal"),
            request.query_params.get("q"),
        )
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @api_route("/api/v1/goals/{goal_id}/diff", methods=["GET"])
    async def api_goal_diff(request: Request, principal: CallerPrincipal) -> Response:
        goal_id = request.path_params["goal_id"]
        diff = await anyio.to_thread.run_sync(service.compare_goal, principal, goal_id)
        return JSONResponse(diff.model_dump(mode="json"))

    @api_route("/api/v1/goals/{goal_id}/reopen", methods=["POST"])
    async def api_reopen_goal(request: Request, principal: CallerPrincipal) -> Response:
        req = await _parse_json_body(request, ReopenGoalRequest)
        goal_id = request.path_params["goal_id"]
        goal = await anyio.to_thread.run_sync(
            lambda: service.reopen_goal(
                principal,
                goal_id=goal_id,
                reason=req.reason,
                expected_revision=req.expected_revision,
            )
        )
        return JSONResponse(goal.model_dump(mode="json"))

    @api_route("/api/v1/goals/{goal_id}/acl", methods=["POST"])
    async def api_update_goal_acl(request: Request, principal: CallerPrincipal) -> Response:
        req = await _parse_json_body(request, UpdateGoalAclRequest)
        goal_id = request.path_params["goal_id"]
        goal = await anyio.to_thread.run_sync(
            lambda: service.update_goal_acl(
                principal,
                goal_id=goal_id,
                visibility=req.visibility,
                acl_principals=req.acl_principals,
                expected_revision=req.expected_revision,
            )
        )
        return JSONResponse(goal.model_dump(mode="json"))

    @api_route("/api/v1/goals/{goal_id}/opinions", methods=["POST"])
    async def api_set_opinion(request: Request, principal: CallerPrincipal) -> Response:
        req = await _parse_json_body(request, HumanOpinionRequest)
        goal_id = request.path_params["goal_id"]
        op = await anyio.to_thread.run_sync(
            lambda: service.set_human_opinion(
                principal,
                goal_id=goal_id,
                opinion=req.opinion,
                preferred_option=req.preferred_option,
                risk_notes=req.risk_notes,
            )
        )
        return JSONResponse(op.model_dump(mode="json"), status_code=201)

    @api_route("/api/v1/artifacts/{artifact_id}/confirm", methods=["POST"])
    async def api_confirm_artifact(request: Request, principal: CallerPrincipal) -> Response:
        req = await _parse_json_body(request, ConfirmArtifactRequest)
        artifact_id = request.path_params["artifact_id"]
        art = await anyio.to_thread.run_sync(
            lambda: service.confirm_artifact(
                principal,
                artifact_id=artifact_id,
                target_state=req.target_state,
                expected_revision=req.expected_revision,
            )
        )
        return JSONResponse(art.model_dump(mode="json"))

    @api_route("/api/v1/critiques/{critique_id}/acknowledge", methods=["POST"])
    async def api_ack_critique(request: Request, principal: CallerPrincipal) -> Response:
        ctype = (request.headers.get("content-type") or "").lower()
        if "application/json" not in ctype:
            raise _UnsupportedMediaTypeError("Content-Type must be application/json")
        critique_id = request.path_params["critique_id"]
        crit = await anyio.to_thread.run_sync(
            lambda: service.acknowledge_critique(principal, critique_id=critique_id)
        )
        return JSONResponse(crit.model_dump(mode="json"))

    @api_route("/api/v1/goals/{goal_id}/decisions", methods=["GET", "POST"])
    async def api_decisions(request: Request, principal: CallerPrincipal) -> Response:
        goal_id = request.path_params["goal_id"]
        if request.method == "GET":
            since = int(request.query_params.get("since_revision", "0"))
            items = await anyio.to_thread.run_sync(
                lambda: service.get_decisions(principal, goal_id, since_revision=since)
            )
            return JSONResponse({"decisions": [d.model_dump(mode="json") for d in items]})

        req = await _parse_json_body(request, CreateDecisionRequest)
        decision = await anyio.to_thread.run_sync(
            lambda: service.record_human_decision(
                principal,
                goal_id=goal_id,
                decision_summary=req.decision_summary,
                rationale=req.rationale,
                accepted_constraints=req.accepted_constraints,
                rejected_options=req.rejected_options,
                resolved_questions=req.resolved_questions,
                new_goal_status=req.new_goal_status,
                expected_revision=req.expected_revision,
            )
        )
        return JSONResponse(decision.model_dump(mode="json"), status_code=201)

    @api_route("/api/v1/decisions/{decision_id}/confirm", methods=["POST"])
    async def api_confirm_decision(request: Request, principal: CallerPrincipal) -> Response:
        req = await _parse_json_body(request, ConfirmDecisionRequest)
        decision_id = request.path_params["decision_id"]
        dec = await anyio.to_thread.run_sync(
            lambda: service.confirm_decision(
                principal,
                decision_id=decision_id,
                approve=req.approve,
                new_goal_status=req.new_goal_status,
            )
        )
        return JSONResponse(dec.model_dump(mode="json"))

    @api_route("/api/v1/grants", methods=["GET"])
    async def api_list_grants(request: Request, principal: CallerPrincipal) -> Response:
        goal_id = request.query_params.get("goal_id")
        status_raw = request.query_params.get("status")
        status = GrantStatus(status_raw) if status_raw else None
        grants = await anyio.to_thread.run_sync(
            lambda: service.list_visible_grants(principal, goal_id=goal_id, status=status)
        )
        return JSONResponse({"grants": [g.model_dump(mode="json") for g in grants]})

    @api_route("/api/v1/grants/{grant_id}/resolve", methods=["POST"])
    async def api_resolve_grant(request: Request, principal: CallerPrincipal) -> Response:
        req = await _parse_json_body(request, ResolveGrantRequest)
        grant_id = request.path_params["grant_id"]
        grant = await anyio.to_thread.run_sync(
            lambda: service.resolve_clarification_grant(
                principal,
                grant_id=grant_id,
                approve=req.approve,
                response_extract=req.response_extract,
            )
        )
        return JSONResponse(grant.model_dump(mode="json"))

    @api_route("/api/v1/events", methods=["GET"])
    async def api_events(request: Request, principal: CallerPrincipal) -> Response:
        limit = int(request.query_params.get("limit", "30"))
        undelivered_only = request.query_params.get("undelivered_only", "").lower() in {
            "1",
            "true",
            "yes",
        }
        mark_raw = request.query_params.get("mark_delivered", "").lower()
        mark_delivered: bool | None = (
            True
            if mark_raw in {"1", "true", "yes"}
            else (False if mark_raw in {"0", "false", "no"} else None)
        )
        events = await anyio.to_thread.run_sync(
            lambda: service.poll_events(
                principal,
                undelivered_only=undelivered_only,
                limit=limit,
                mark_delivered=mark_delivered,
            )
        )
        return JSONResponse({"events": [e.model_dump(mode="json") for e in events]})

    @api_route("/api/v1/seed", methods=["POST"])
    async def api_seed(request: Request, principal: CallerPrincipal) -> Response:
        if not principal.has_scope("admin:*") and not principal.has_scope("admin:seed"):
            raise AuthorizationError("Requires admin:seed or admin:* scope")
        req = await _parse_json_body(request, SeedRequest)
        seeded = []
        if req.adr_dir:
            if cfg.allowed_adr_root is None:
                raise AuthorizationError(
                    "Remote adr_dir seeding is disabled unless AGENTCONNECT_ALLOWED_ADR_ROOT "
                    "is configured"
                )
            allowed_root = cfg.allowed_adr_root.resolve()
            target_dir = Path(req.adr_dir).resolve()
            if not target_dir.is_relative_to(allowed_root):
                raise AuthorizationError("adr_dir must reside within AGENTCONNECT_ALLOWED_ADR_ROOT")
            seeded.extend(
                await anyio.to_thread.run_sync(
                    seed_from_markdown_dir, service, principal, target_dir
                )
            )
        if req.github_repo:
            try:
                gh_seeded = await anyio.to_thread.run_sync(
                    lambda: fetch_and_seed_github_repo(
                        service,
                        principal,
                        req.github_repo or "",
                        github_token=req.github_token,
                        limit=req.limit,
                    )
                )
            except (httpx.HTTPError, RuntimeError) as exc:
                raise _ExternalUpstreamError(f"GitHub seeder upstream error: {exc}") from exc
            seeded.extend(gh_seeded)
        return JSONResponse(
            {"seeded_count": len(seeded), "goals": [r.goal.goal_id for r in seeded]}
        )

    @api_route("/api/v1/tokens", methods=["POST"])
    async def api_create_token(request: Request, principal: CallerPrincipal) -> Response:
        if not principal.has_scope("admin:tokens"):
            raise AuthorizationError("Requires admin:tokens or admin:* scope")
        req = await _parse_json_body(request, CreateTokenRequest)

        target_ws = req.workspace_id or principal.workspace_id
        if not principal.has_scope("admin:*"):
            if req.user_id != principal.user_id:
                raise AuthorizationError("Cannot issue token for another user without admin:*")
            if not set(req.groups).issubset(principal.groups):
                raise AuthorizationError("Cannot grant additional groups without admin:*")
            if target_ws != principal.workspace_id:
                raise AuthorizationError(
                    "Cannot issue token for a different workspace without admin:*"
                )
            if not set(req.scopes).issubset(principal.scopes):
                raise AuthorizationError(
                    "Cannot mint scopes exceeding caller's own scopes without admin:*"
                )

        jti = uuid.uuid4().hex
        tok = issue_access_token(
            cfg,
            jti=jti,
            user_id=req.user_id,
            agent_id=req.agent_id or f"agent-{req.user_id}",
            workspace_id=target_ws,
            groups=req.groups,
            scopes=req.scopes,
            ttl_seconds=req.ttl_seconds,
        )
        audit_rec = service._make_audit(
            principal,
            "ISSUE_TOKEN",
            "token",
            req.user_id,
            {"workspace_id": target_ws, "scopes": req.scopes, "jti": jti},
        )
        await anyio.to_thread.run_sync(backend.append_audit, audit_rec)
        return JSONResponse({"token": tok, "jti": jti}, status_code=201)

    @api_route("/api/v1/audit", methods=["GET"])
    async def api_audit(request: Request, principal: CallerPrincipal) -> Response:
        limit = int(request.query_params.get("limit", "50"))
        records = await anyio.to_thread.run_sync(
            lambda: service.list_audit_records(principal, limit=limit)
        )
        return JSONResponse({"audit": [r.model_dump(mode="json") for r in records]})

    @api_route("/api/v1/integrations/status", methods=["GET"])
    async def api_integrations_status(request: Request, principal: CallerPrincipal) -> Response:
        status_payload = await anyio.to_thread.run_sync(service.get_integration_status, principal)
        return JSONResponse(status_payload)

    def _require_oauth_control(principal: CallerPrincipal) -> None:
        if not principal.has_scope("human:confirm") and not principal.has_scope("admin:*"):
            raise AuthorizationError("Requires human:confirm or admin:* scope")

    @api_route("/api/v1/oauth/clients", methods=["GET"])
    async def api_list_oauth_clients(request: Request, principal: CallerPrincipal) -> Response:
        _require_oauth_control(principal)
        is_admin = principal.has_scope("admin:*")
        now = utc_now()

        def _load() -> list[dict[str, Any]]:
            clients = backend.list_oauth_records("oauth_client", limit=100)
            sessions = backend.list_oauth_records("oauth_refresh", now=now, limit=500)
            counts: dict[str, int] = {}
            for _k, sess, _exp in sessions:
                s_user = str(
                    (sess.get("principal") or {}).get("user_id") or sess.get("subject") or ""
                )
                if not is_admin and s_user != principal.user_id:
                    continue
                cid = str(sess.get("client_id") or "")
                if cid:
                    counts[cid] = counts.get(cid, 0) + 1
            out: list[dict[str, Any]] = []
            for cid, payload, _exp in clients:
                if not is_admin and cid not in counts:
                    continue
                out.append(
                    {
                        "client_id": cid,
                        "client_name": str(payload.get("client_name") or ""),
                        "redirect_uris": list(payload.get("redirect_uris") or [])[:4],
                        "token_endpoint_auth_method": str(
                            payload.get("token_endpoint_auth_method") or ""
                        ),
                        "active_sessions": counts.get(cid, 0),
                    }
                )
            return out

        return JSONResponse({"clients": await anyio.to_thread.run_sync(_load)})

    @api_route("/api/v1/oauth/clients/{client_id}", methods=["DELETE"])
    async def api_delete_oauth_client(request: Request, principal: CallerPrincipal) -> Response:
        _require_oauth_control(principal)
        is_admin = principal.has_scope("admin:*")
        target_id = request.path_params["client_id"]

        def _revoke() -> dict[str, int]:
            revoked_clients, revoked_sessions = backend.revoke_oauth_client(
                target_id, None if is_admin else principal.user_id
            )
            if revoked_clients == 0 and revoked_sessions == 0:
                raise NotFoundError(f"OAuth client '{target_id}' not found")
            backend.append_audit(
                service._make_audit(
                    principal,
                    "REVOKE_OAUTH_CLIENT",
                    "oauth_client",
                    target_id,
                    {"revoked_sessions": revoked_sessions},
                )
            )
            return {
                "revoked_clients": revoked_clients,
                "revoked_sessions": revoked_sessions,
            }

        return JSONResponse(await anyio.to_thread.run_sync(_revoke))

    @api_route("/api/v1/oauth/sessions", methods=["GET"])
    async def api_list_oauth_sessions(request: Request, principal: CallerPrincipal) -> Response:
        _require_oauth_control(principal)
        is_admin = principal.has_scope("admin:*")
        now = utc_now()

        def _load() -> list[dict[str, Any]]:
            sessions = backend.list_oauth_records("oauth_refresh", now=now, limit=200)
            out: list[dict[str, Any]] = []
            for key, payload, exp in sessions:
                p_obj = payload.get("principal") or {}
                s_user = str(p_obj.get("user_id") or payload.get("subject") or "")
                if not is_admin and s_user != principal.user_id:
                    continue
                out.append(
                    {
                        "session_id": key,
                        "user_id": s_user,
                        "agent_id": str(p_obj.get("agent_id") or ""),
                        "client_id": str(payload.get("client_id") or ""),
                        "scopes": list(payload.get("scopes") or []),
                        "expires_at": exp.isoformat() if exp else None,
                    }
                )
            return out

        return JSONResponse({"sessions": await anyio.to_thread.run_sync(_load)})

    @api_route("/api/v1/oauth/sessions/{session_id}", methods=["DELETE"])
    async def api_delete_oauth_session(request: Request, principal: CallerPrincipal) -> Response:
        _require_oauth_control(principal)
        is_admin = principal.has_scope("admin:*")
        session_id = request.path_params["session_id"].strip()
        if len(session_id) < 8:
            raise ValueError("session_id must be at least 8 characters")

        def _revoke() -> dict[str, int]:
            payload = backend.get_oauth_record("oauth_refresh", session_id)
            if payload is None:
                raise NotFoundError(f"OAuth session '{session_id}' not found")
            user = (payload.get("principal") or {}).get("user_id") or payload.get("subject")
            if not is_admin and user != principal.user_id:
                raise AuthorizationError("Cannot revoke another user's OAuth session")
            revoked = int(backend.consume_oauth_record("oauth_refresh", session_id) is not None)
            backend.append_audit(
                service._make_audit(
                    principal,
                    "REVOKE_OAUTH_SESSION",
                    "oauth_refresh",
                    session_id,
                    {"revoked_sessions": revoked},
                )
            )
            return {"revoked_sessions": revoked}

        return JSONResponse(await anyio.to_thread.run_sync(_revoke))

    @mcp.custom_route("/api/v1/integrations/github/webhook", methods=["POST"])
    async def api_github_webhook(request: Request) -> Response:
        try:
            raw_body = await request.body()
            delivery_id = request.headers.get("x-github-delivery")
            await anyio.to_thread.run_sync(
                lambda: verify_github_signature(
                    raw_body,
                    request.headers.get("x-hub-signature-256"),
                    cfg,
                    delivery_id=delivery_id,
                    service=service,
                )
            )
            payload = parse_github_webhook_payload(raw_body, request.headers.get("content-type"))
            event_name = request.headers.get("x-github-event", "pull_request")
            result = await anyio.to_thread.run_sync(
                lambda: handle_github_webhook(service, cfg, event_name=event_name, payload=payload)
            )
            return JSONResponse(result)
        except Exception as exc:  # noqa: BLE001
            return _error_json(exc)

    @mcp.custom_route("/api/v1/integrations/reviews/{connector}", methods=["POST"])
    async def api_review_callback(request: Request) -> Response:
        try:
            result = await handle_review(
                service, request.path_params["connector"], request.headers, await request.body()
            )
            return JSONResponse(result, headers={"Cache-Control": "no-store"})
        except httpx.HTTPError:
            return JSONResponse({"error": "Review provider unavailable"}, status_code=502)
        except Exception as exc:
            return _error_json(exc)

    @mcp.custom_route("/api/v1/integrations/slack/command", methods=["POST"])
    async def api_slack_command(request: Request) -> Response:
        try:
            raw_body = await request.body()
            await anyio.to_thread.run_sync(
                lambda: verify_slack_signature(
                    raw_body,
                    request.headers.get("x-slack-request-timestamp"),
                    request.headers.get("x-slack-signature"),
                    cfg,
                    service=service,
                )
            )
            result = await anyio.to_thread.run_sync(
                lambda: handle_slack_command(service, cfg, raw_form_body=raw_body)
            )
            return JSONResponse(result)
        except Exception as exc:  # noqa: BLE001
            return _error_json(exc)

    @api_route("/api/v1/transcripts/ingest", methods=["POST"])
    @api_route("/api/v1/goals/{goal_id}/transcript", methods=["POST"])
    async def api_ingest_transcript(request: Request, principal: CallerPrincipal) -> Response:
        req = await _parse_json_body(request, IngestTranscriptRequest)
        result = await anyio.to_thread.run_sync(
            lambda: service.ingest_call_transcript(
                principal,
                transcript_text=req.transcript_text,
                goal_id=request.path_params.get("goal_id"),
                expected_revision=req.expected_revision,
                title=req.title,
                decision_summary=req.decision_summary,
                rationale=req.rationale,
                accepted_constraints=req.accepted_constraints or None,
                rejected_options=req.rejected_options or None,
                open_questions=req.open_questions or None,
                external_ref=req.external_ref,
            )
        )
        return JSONResponse(result, status_code=201)

    @mcp.custom_route("/favicon.ico", methods=["GET"])
    async def favicon_no_content(_request: Request) -> Response:
        return Response(status_code=204, headers={"Cache-Control": "public, max-age=86400"})

    if auth_settings is not None:
        oauth_meta_payload = build_metadata(
            auth_settings.issuer_url,
            auth_settings.service_documentation_url,
            auth_settings.client_registration_options or ClientRegistrationOptions(),
            auth_settings.revocation_options or RevocationOptions(),
        ).model_dump(mode="json", exclude_none=True)
        assert auth_settings.resource_server_url is not None
        pr_meta_payload = ProtectedResourceMetadata(
            resource=auth_settings.resource_server_url,
            authorization_servers=[auth_settings.issuer_url],
            scopes_supported=oauth_meta_payload["scopes_supported"],
        ).model_dump(mode="json", exclude_none=True)

        @mcp.custom_route("/oauth/consent", methods=["GET", "POST"])
        async def oauth_consent(request: Request) -> Response:
            return await handle_consent_request(request, cfg, backend)

        @mcp.custom_route("/oauth/sso/start", methods=["POST"])
        async def oauth_sso_start(request: Request) -> Response:
            return await handle_sso_start(request, cfg, backend)

        @mcp.custom_route("/oauth/sso/callback", methods=["GET"])
        async def oauth_sso_callback(request: Request) -> Response:
            return await handle_sso_callback(request, cfg, backend)

        @mcp.custom_route("/oauth/dashboard/login", methods=["GET"])
        async def oauth_dashboard_login(request: Request) -> Response:
            return await handle_dashboard_sso_login(request, cfg, backend)

        @mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET", "OPTIONS"])
        async def oauth_protected_resource_root(request: Request) -> Response:
            if request.method == "OPTIONS":
                return Response(status_code=204)
            return JSONResponse(pr_meta_payload)

        @mcp.custom_route("/.well-known/openid-configuration", methods=["GET", "OPTIONS"])
        async def oauth_oidc_discovery_alias(request: Request) -> Response:
            if request.method == "OPTIONS":
                return Response(status_code=204)
            return JSONResponse(oauth_meta_payload)
