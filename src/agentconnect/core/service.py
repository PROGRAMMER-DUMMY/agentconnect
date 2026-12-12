"""Core domain service enforcing security, concurrency, RBAC, and workflow invariants."""

from __future__ import annotations

import re
import uuid
from datetime import timedelta
from typing import Any

from agentconnect.config import Settings
from agentconnect.core.diff import build_conflict_diff
from agentconnect.core.vocab import expand_query_terms, find_similar_goals, normalize_tags
from agentconnect.integrations.transcripts import parse_meeting_transcript
from agentconnect.models import (
    CONTEXT_MAX,
    Artifact,
    ArtifactType,
    AuditRecord,
    CallerPrincipal,
    CheckGoalsResult,
    ClarificationGrant,
    ConflictDiff,
    CritiqueEntry,
    CritiqueKind,
    CritiqueStatus,
    DecisionStatus,
    Goal,
    GoalMatchSummary,
    GoalStatus,
    GrantStatus,
    HumanDecision,
    HumanOpinion,
    OutboxEvent,
    PublishResult,
    StructuredArtifactBody,
    VerificationState,
    VisibilityScope,
    utc_now,
)
from agentconnect.security.auth import issue_preflight_token, verify_preflight_token
from agentconnect.security.scrubber import (
    sanitize_and_check_text,
    sanitize_structured_body,
    sanitize_text_list,
)
from agentconnect.security.signing import canonical_digest
from agentconnect.storage.base import AuthorizationError, NotFoundError, StorageBackend


def _validate_acl(entries: list[str] | None) -> list[str]:
    principals = list(dict.fromkeys(item.strip() for item in entries or [] if item.strip()))
    if len(principals) > 30 or any(
        not re.fullmatch(r"(?:(?:user|group):)?[A-Za-z0-9._@+-]{1,64}", p) for p in principals
    ):
        raise ValueError("Invalid ACL principals")
    return principals


def _short_id(prefix: str, *, hex_chars: int = 10) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:hex_chars].upper()}"


class AgentConnectService:
    """Unified control-plane service used by MCP tools, HTTP API, and CLI."""

    def __init__(self, store: StorageBackend, settings: Settings) -> None:
        self.store = store
        self.settings = settings
        self.store.init_schema()

    def _can_view_goal(self, principal: CallerPrincipal, goal: Goal) -> bool:
        if goal.workspace_id != principal.workspace_id:
            return False
        if goal.visibility == VisibilityScope.TEAM_PUBLIC:
            return True
        if goal.owner_user == principal.user_id:
            return True
        if goal.visibility == VisibilityScope.PROJECT_ACL:
            allowed = set(goal.acl_principals)
            if principal.user_id in allowed or f"user:{principal.user_id}" in allowed:
                return True
            for g in principal.groups:
                if g in allowed or f"group:{g}" in allowed:
                    return True
        return False

    def _require_goal_access(self, principal: CallerPrincipal, goal_id: str) -> Goal:
        goal = self.store.get_goal(principal.workspace_id, goal_id)
        if not goal:
            raise NotFoundError(f"Goal '{goal_id}' not found")
        if not self._can_view_goal(principal, goal):
            raise AuthorizationError(
                f"Caller '{principal.user_id}' lacks visibility access to '{goal_id}'"
            )
        return goal

    def _make_audit(
        self,
        principal: CallerPrincipal,
        action: str,
        resource_type: str,
        resource_id: str,
        details: dict[str, Any] | None = None,
    ) -> AuditRecord:
        return AuditRecord(
            audit_id=_short_id("AUD", hex_chars=24),
            workspace_id=principal.workspace_id,
            actor_user=principal.user_id,
            actor_agent=principal.agent_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details or {},
            created_at=utc_now(),
        )

    def _make_event(
        self,
        principal: CallerPrincipal,
        event_type: str,
        goal_id: str,
        target_users: list[str],
        payload: dict[str, Any],
    ) -> OutboxEvent:
        targets = [u for u in dict.fromkeys(target_users) if u != principal.user_id]
        return OutboxEvent(
            event_id=_short_id("EVT", hex_chars=24),
            workspace_id=principal.workspace_id,
            event_type=event_type,
            goal_id=goal_id,
            actor_user=principal.user_id,
            target_users=targets,
            payload=payload,
            created_at=utc_now(),
        )

    def check_goals(
        self,
        principal: CallerPrincipal,
        query: str | None = None,
        tags: list[str] | None = None,
        include_stale: bool = True,
        limit: int = 10,
        *,
        statuses: list[GoalStatus] | None = None,
    ) -> CheckGoalsResult:
        """Run pre-flight search on the Goal Board and issue a preflight_token."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")

        now = utc_now()
        decayed = self.store.decay_stale_goals(principal.workspace_id, now)
        norm_tags = normalize_tags(tags or [], limit=6) if tags else None
        expanded_query = expand_query_terms(query)

        visible = self.store.search_goals(
            workspace_id=principal.workspace_id,
            query=expanded_query,
            tags=norm_tags,
            include_stale=include_stale,
            statuses=statuses,
            limit=max(1, min(limit, 25)),
            viewer_user=principal.user_id,
            viewer_groups=principal.groups,
        )
        # Double-check visibility in Python as defense-in-depth.
        visible = [g for g in visible if self._can_view_goal(principal, g)]

        char_budget = max(400, self.settings.max_response_tokens * 4)
        used_chars = 0
        summaries: list[GoalMatchSummary] = []
        truncated = False
        for g in visible:
            entry = GoalMatchSummary(
                goal_id=g.goal_id,
                title=g.title,
                owner_user=g.owner_user,
                owner_agent=g.owner_agent,
                status=g.status,
                visibility=g.visibility,
                revision=g.revision,
                domain_tags=g.domain_tags,
                summary=g.summary,
                updated_at=g.updated_at,
            )
            entry_cost = len(entry.model_dump_json())
            if summaries and used_chars + entry_cost > char_budget:
                truncated = True
                break
            summaries.append(entry)
            used_chars += entry_cost

        fp = f"{query or ''}|{','.join(norm_tags or [])}"
        token, _ = issue_preflight_token(principal, fp, self.settings)
        expires_at = now + timedelta(seconds=self.settings.preflight_ttl_seconds)

        return CheckGoalsResult(
            goals=summaries,
            preflight_token=token,
            preflight_expires_at=expires_at,
            decayed_count=decayed,
            truncated=truncated,
        )

    def publish_context(
        self,
        principal: CallerPrincipal,
        *,
        preflight_token: str | None,
        artifact_type: ArtifactType,
        structured_body: StructuredArtifactBody,
        goal_id: str | None = None,
        expected_revision: int | None = None,
        title: str | None = None,
        summary: str | None = None,
        domain_tags: list[str] | None = None,
        keywords: list[str] | None = None,
        visibility: VisibilityScope = VisibilityScope.TEAM_PUBLIC,
        acl_principals: list[str] | None = None,
        external_ref: str | None = None,
        idempotency_key: str | None = None,
    ) -> PublishResult:
        """Create or update a Goal and publish a scrubbed AGENT_HYPOTHESIS artifact."""
        if not principal.has_scope("agent:write"):
            raise AuthorizationError("Caller lacks 'agent:write' scope")

        verify_preflight_token(preflight_token, principal, self.settings)

        redactions: list[str] = []
        clean_body, body_findings = sanitize_structured_body(
            structured_body, policy=self.settings.secret_policy
        )
        redactions.extend(body_findings)

        clean_keywords_raw, kw_findings = sanitize_text_list(
            keywords or [], policy=self.settings.secret_policy
        )
        redactions.extend(kw_findings)

        clean_tags_raw, tag_findings = sanitize_text_list(
            domain_tags or [], policy=self.settings.secret_policy
        )
        redactions.extend(tag_findings)

        clean_acl = _validate_acl(acl_principals)

        clean_ext_ref: str | None = None
        if external_ref is not None:
            clean_ext_ref, ext_findings = sanitize_and_check_text(
                external_ref.strip(), policy=self.settings.secret_policy
            )
            redactions.extend(ext_findings)
            if not clean_ext_ref:
                clean_ext_ref = None

        norm_tags = normalize_tags(clean_tags_raw or clean_keywords_raw or ["general"], limit=5)
        if not norm_tags:
            norm_tags = ["general"]

        now = utc_now()
        ttl_expires = now + timedelta(hours=self.settings.goal_ttl_hours)

        clean_summary: str | None = None
        if summary is not None:
            clean_summary, sum_findings = sanitize_and_check_text(
                summary.strip(), policy=self.settings.secret_policy
            )
            redactions.extend(sum_findings)
            if len(clean_summary) < 3:
                raise ValueError("Goal 'summary' must be at least 3 characters")
            clean_summary = clean_summary[:500]

        artifact_id = _short_id("ART")
        target_goal_id = goal_id or _short_id("GOAL")

        digest = canonical_digest(
            {
                "goal_id": target_goal_id,
                "type": artifact_type.value,
                "author_user": principal.user_id,
                "body": clean_body.model_dump(),
            }
        )
        if idempotency_key:
            idempotency_key = canonical_digest([principal.user_id, idempotency_key])
        req_hash = canonical_digest(
            {
                "user": principal.user_id,
                "goal_id": goal_id,
                "expected_revision": expected_revision,
                "title": title,
                "summary": summary,
                "type": artifact_type.value,
                "body": structured_body.model_dump(),
                "domain_tags": domain_tags,
                "keywords": keywords,
                "visibility": visibility.value,
                "acl_principals": acl_principals,
                "external_ref": external_ref,
            }
        )

        # Invariant: agent MCP writes are ALWAYS AGENT_HYPOTHESIS; never human-confirmed.
        artifact = Artifact(
            artifact_id=artifact_id,
            goal_id=target_goal_id,
            workspace_id=principal.workspace_id,
            origin_node=self.settings.node_id,
            type=artifact_type,
            author_user=principal.user_id,
            author_agent=principal.agent_id,
            keywords=normalize_tags(clean_keywords_raw or norm_tags, limit=8),
            structured_body=clean_body,
            verification_state=VerificationState.AGENT_HYPOTHESIS,
            confirmed_by=None,
            confirmed_at=None,
            revision=1,
            content_digest=digest,
            created_at=now,
            updated_at=now,
        )

        if goal_id is None:
            if not title or len(title.strip()) < 3:
                raise ValueError("Creating a new goal requires a 'title' (min 3 characters)")
            clean_title, title_findings = sanitize_and_check_text(
                title.strip(), policy=self.settings.secret_policy
            )
            redactions.extend(title_findings)
            if len(clean_title) < 3:
                raise ValueError("Goal 'title' must be at least 3 characters")

            effective_summary = clean_summary or clean_body.context[:240]
            if len(effective_summary) < 3:
                effective_summary = clean_title

            existing_visible = self.store.search_goals(
                workspace_id=principal.workspace_id,
                query=expand_query_terms(clean_title),
                tags=norm_tags,
                include_stale=True,
                limit=15,
                viewer_user=principal.user_id,
                viewer_groups=principal.groups,
            )
            similar_warning = find_similar_goals(
                title=clean_title,
                summary=effective_summary,
                tags=norm_tags,
                existing_goals=existing_visible,
                threshold=self.settings.similarity_dedup_threshold,
            )

            goal = Goal(
                goal_id=target_goal_id,
                workspace_id=principal.workspace_id,
                origin_node=self.settings.node_id,
                title=clean_title[:200],
                summary=effective_summary[:500],
                owner_user=principal.user_id,
                owner_agent=principal.agent_id,
                domain_tags=norm_tags,
                visibility=visibility,
                acl_principals=clean_acl,
                status=GoalStatus.ACTIVE,
                revision=1,
                ttl_expires_at=ttl_expires,
                external_ref=clean_ext_ref,
                created_at=now,
                updated_at=now,
            )
            ev = self._make_event(
                principal,
                "GOAL_CREATED",
                goal.goal_id,
                ["*"],
                {"title": goal.title, "artifact_id": artifact.artifact_id},
            )
            aud = self._make_audit(
                principal,
                "CREATE_GOAL_ARTIFACT",
                "goal",
                goal.goal_id,
                {
                    "artifact_id": artifact.artifact_id,
                    "redactions": sorted(set(redactions)),
                },
            )
            created_goal, created_art, replayed = self.store.create_goal_and_artifact(
                goal,
                artifact,
                event=ev,
                audit=aud,
                idempotency_key=idempotency_key,
                request_hash=req_hash,
            )
            return PublishResult(
                goal=created_goal,
                artifact=created_art,
                similar_goals_warning=[] if replayed else similar_warning,
                redactions_applied=sorted(set(redactions)),
                idempotent_replay=replayed,
            )

        existing_goal = self._require_goal_access(principal, goal_id)
        if expected_revision is None:
            raise ValueError(
                f"Updating existing goal '{goal_id}' requires 'expected_revision' "
                f"(current revision is {existing_goal.revision})."
            )

        participants = self.store.list_goal_participants(principal.workspace_id, goal_id)
        ev = self._make_event(
            principal,
            "ARTIFACT_PUBLISHED",
            goal_id,
            participants,
            {"artifact_id": artifact.artifact_id, "type": artifact.type.value},
        )
        aud = self._make_audit(
            principal,
            "PUBLISH_ARTIFACT",
            "artifact",
            artifact.artifact_id,
            {"goal_id": goal_id, "redactions": sorted(set(redactions))},
        )
        updated_goal, created_art, replayed = self.store.update_goal_and_add_artifact(
            workspace_id=principal.workspace_id,
            goal_id=goal_id,
            expected_revision=expected_revision,
            summary=clean_summary if existing_goal.owner_user == principal.user_id else None,
            domain_tags=norm_tags if domain_tags else None,
            ttl_expires_at=ttl_expires,
            artifact=artifact,
            event=ev,
            audit=aud,
            idempotency_key=idempotency_key,
            request_hash=req_hash,
        )
        return PublishResult(
            goal=updated_goal,
            artifact=created_art,
            similar_goals_warning=[],
            redactions_applied=sorted(set(redactions)),
            idempotent_replay=replayed,
        )

    def compare_goal(self, principal: CallerPrincipal, goal_id: str) -> ConflictDiff:
        """Produce a side-by-side comparison of constraints, options, and human opinions."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        goal = self._require_goal_access(principal, goal_id)
        artifacts = self.store.list_artifacts(principal.workspace_id, goal_id)
        return self._goal_diff(goal, artifacts)

    def _goal_diff(self, goal: Goal, artifacts: list[Artifact]) -> ConflictDiff:
        critiques = self.store.list_critiques(goal.workspace_id, goal.goal_id)
        decisions = self.store.list_decisions(
            goal.workspace_id, goal.goal_id, since_revision=0, include_pending=True
        )
        opinions = self.store.list_human_opinions(goal.workspace_id, goal.goal_id)
        return build_conflict_diff(goal, artifacts, critiques, decisions, opinions)

    def trace_workspace(
        self, principal: CallerPrincipal, goal_id: str | None, query: str | None
    ) -> dict[str, Any]:
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        # check_goals also ages goals and issues a preflight token. Observing must do neither.
        goals = self.store.search_goals(
            principal.workspace_id,
            query=expand_query_terms(query),
            tags=None,
            include_stale=True,
            statuses=list(GoalStatus),
            limit=26,
            viewer_user=principal.user_id,
            viewer_groups=principal.groups,
        )
        visible = [g for g in goals if self._can_view_goal(principal, g)]
        result: dict[str, Any] = {
            "goals": [
                g.model_dump(mode="json", include={"goal_id", "title", "status", "updated_at"})
                for g in visible[:25]
            ],
            "truncated": len(visible) > 25,
            "trace": None,
        }
        if not goal_id and not visible:
            return result
        goal = self._require_goal_access(principal, goal_id) if goal_id else visible[0]
        artifacts = self.store.list_artifacts(goal.workspace_id, goal.goal_id)
        diff = self._goal_diff(goal, artifacts)
        trace = diff.model_dump(
            mode="json",
            include={
                "goal_id",
                "goal_title",
                "goal_status",
                "goal_owner_user",
                "goal_owner_agent",
                "goal_created_at",
                "proposals",
                "critiques",
                "human_opinions",
                "potential_conflicts",
                "open_questions",
                "pending_decisions",
                "latest_decisions",
            },
        )
        trace["summary"] = goal.summary
        contexts = {a.artifact_id: a.structured_body.context for a in artifacts}
        for proposal in trace["proposals"]:
            proposal["context"] = contexts[proposal["artifact_id"]]
        trace["clarifications"] = [
            grant.model_dump(
                mode="json",
                include={
                    "artifact_id",
                    "requester_user",
                    "requester_agent",
                    "question",
                    "status",
                    "created_at",
                },
            )
            for grant in self.list_visible_grants(principal, goal_id=goal.goal_id)
        ]
        result["trace"] = trace
        return result

    def post_critique(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        artifact_id: str,
        kind: CritiqueKind,
        evidence_ref: str,
        summary: str,
        proposed_alternative: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[CritiqueEntry, bool]:
        """Post an evidence-backed critique/query capped at max_critique_rounds."""
        if not principal.has_scope("agent:write"):
            raise AuthorizationError("Caller lacks 'agent:write' scope")
        goal = self._require_goal_access(principal, goal_id)
        if goal.status in (GoalStatus.CLOSED, GoalStatus.CONVERGED):
            raise ValueError(
                f"Goal '{goal_id}' is {goal.status.value}; reopen before posting new critiques"
            )
        artifact = self.store.get_artifact(principal.workspace_id, artifact_id)
        if not artifact or artifact.goal_id != goal_id:
            raise NotFoundError(f"Artifact '{artifact_id}' not found under goal '{goal_id}'")

        clean_ev, _ = sanitize_and_check_text(evidence_ref, policy=self.settings.secret_policy)
        clean_sum, _ = sanitize_and_check_text(summary, policy=self.settings.secret_policy)
        clean_alt: str | None = None
        if proposed_alternative:
            clean_alt, _ = sanitize_and_check_text(
                proposed_alternative, policy=self.settings.secret_policy
            )

        entry = CritiqueEntry(
            critique_id=_short_id("CRT"),
            goal_id=goal_id,
            artifact_id=artifact_id,
            workspace_id=principal.workspace_id,
            author_user=principal.user_id,
            author_agent=principal.agent_id,
            kind=kind,
            round_number=1,
            status=CritiqueStatus.OPEN,
            evidence_ref=clean_ev,
            summary=clean_sum,
            proposed_alternative=clean_alt,
            created_at=utc_now(),
        )
        participants = self.store.list_goal_participants(principal.workspace_id, goal_id)
        ev = self._make_event(
            principal,
            "CRITIQUE_POSTED",
            goal_id,
            participants,
            {"critique_id": entry.critique_id, "artifact_id": artifact_id},
        )
        aud = self._make_audit(
            principal,
            "POST_CRITIQUE",
            "critique",
            entry.critique_id,
            {"goal_id": goal_id, "artifact_id": artifact_id},
        )
        if idempotency_key:
            idempotency_key = canonical_digest([principal.user_id, idempotency_key])
        req_hash = canonical_digest(
            {
                "user": principal.user_id,
                "goal_id": goal_id,
                "artifact_id": artifact_id,
                "kind": kind.value,
                "evidence_ref": evidence_ref,
                "summary": summary,
                "proposed_alternative": proposed_alternative,
            }
        )
        stored, escalated, _ = self.store.add_critique(
            entry,
            max_rounds=self.settings.max_critique_rounds,
            event=ev,
            audit=aud,
            idempotency_key=idempotency_key,
            request_hash=req_hash,
        )
        return stored, escalated

    def acknowledge_critique(
        self, principal: CallerPrincipal, *, critique_id: str
    ) -> CritiqueEntry:
        """Acknowledge an open/disputed critique (requires human:confirm scope & goal access)."""
        if not principal.has_scope("human:confirm"):
            raise AuthorizationError("Caller lacks 'human:confirm' scope")
        existing = self.store.get_critique(principal.workspace_id, critique_id)
        if not existing:
            raise NotFoundError(f"Critique '{critique_id}' not found")
        self._require_goal_access(principal, existing.goal_id)
        return self.store.acknowledge_critique(
            principal.workspace_id,
            critique_id,
            principal.user_id,
            utc_now(),
            audit=self._make_audit(principal, "ACKNOWLEDGE_CRITIQUE", "critique", critique_id),
        )

    def set_human_opinion(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        opinion: str,
        preferred_option: str | None = None,
        risk_notes: str | None = None,
    ) -> HumanOpinion:
        """Record or update an authenticated human engineer's stance on a Goal."""
        if not principal.has_scope("human:confirm"):
            raise AuthorizationError(
                "Only authenticated human principals with 'human:confirm' scope can set opinions"
            )
        goal = self._require_goal_access(principal, goal_id)
        if goal.status == GoalStatus.CLOSED:
            raise ValueError(f"Goal '{goal_id}' is CLOSED")

        clean_op, _ = sanitize_and_check_text(opinion.strip(), policy=self.settings.secret_policy)
        clean_pref: str | None = None
        if preferred_option:
            clean_pref, _ = sanitize_and_check_text(
                preferred_option.strip(), policy=self.settings.secret_policy
            )
        clean_risk: str | None = None
        if risk_notes:
            clean_risk, _ = sanitize_and_check_text(
                risk_notes.strip(), policy=self.settings.secret_policy
            )

        now = utc_now()
        model = HumanOpinion(
            opinion_id=_short_id("OPN"),
            goal_id=goal_id,
            workspace_id=principal.workspace_id,
            user_id=principal.user_id,
            opinion=clean_op,
            preferred_option=clean_pref,
            risk_notes=clean_risk,
            authored_by_human=True,
            created_at=now,
            updated_at=now,
        )
        participants = self.store.list_goal_participants(principal.workspace_id, goal_id)
        ev = self._make_event(
            principal,
            "HUMAN_OPINION_UPDATED",
            goal_id,
            participants,
            {"user_id": principal.user_id, "opinion_id": model.opinion_id},
        )
        aud = self._make_audit(
            principal,
            "SET_HUMAN_OPINION",
            "goal",
            goal_id,
            {"opinion_id": model.opinion_id},
        )
        return self.store.set_human_opinion(model, event=ev, audit=aud)

    def confirm_artifact(
        self,
        principal: CallerPrincipal,
        *,
        artifact_id: str,
        target_state: VerificationState,
        expected_revision: int | None = None,
    ) -> Artifact:
        """Promote an artifact to HUMAN_CONFIRMED or CI_VERIFIED (human/CI scope required)."""
        if target_state == VerificationState.AGENT_HYPOTHESIS:
            raise ValueError("Target verification state must be HUMAN_CONFIRMED or CI_VERIFIED")
        if target_state == VerificationState.HUMAN_CONFIRMED and not principal.has_scope(
            "human:confirm"
        ):
            raise AuthorizationError(
                "Only authenticated principals with 'human:confirm' scope can set HUMAN_CONFIRMED"
            )
        if target_state == VerificationState.CI_VERIFIED and not (
            principal.has_scope("ci:verify") or principal.has_scope("human:confirm")
        ):
            raise AuthorizationError("Caller lacks 'ci:verify' or 'human:confirm' scope")

        artifact = self.store.get_artifact(principal.workspace_id, artifact_id)
        if not artifact:
            raise NotFoundError(f"Artifact '{artifact_id}' not found")
        goal = self._require_goal_access(principal, artifact.goal_id)
        if goal.status == GoalStatus.CLOSED:
            raise ValueError(f"Goal '{goal.goal_id}' is CLOSED")

        ev = self._make_event(
            principal,
            "ARTIFACT_CONFIRMED",
            goal.goal_id,
            self.store.list_goal_participants(principal.workspace_id, goal.goal_id),
            {"artifact_id": artifact_id, "verification_state": target_state.value},
        )
        aud = self._make_audit(
            principal,
            "CONFIRM_ARTIFACT",
            "artifact",
            artifact_id,
            {"target_state": target_state.value},
        )
        return self.store.confirm_artifact(
            workspace_id=principal.workspace_id,
            artifact_id=artifact_id,
            target_state=target_state,
            confirmed_by=principal.user_id,
            confirmed_at=utc_now(),
            expected_revision=expected_revision,
            event=ev,
            audit=aud,
        )

    def propose_decision(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        decision_summary: str,
        rationale: str,
        accepted_constraints: list[str] | None = None,
        rejected_options: list[str] | None = None,
        resolved_questions: dict[str, str] | None = None,
    ) -> HumanDecision:
        """Create a PENDING_HUMAN decision draft from desktop chat requiring human confirmation."""
        if not principal.has_scope("agent:write"):
            raise AuthorizationError("Caller lacks 'agent:write' scope")
        goal = self._require_goal_access(principal, goal_id)
        if goal.status == GoalStatus.CLOSED:
            raise ValueError(f"Goal '{goal_id}' is CLOSED")

        clean_summary, _ = sanitize_and_check_text(
            decision_summary, policy=self.settings.secret_policy
        )
        clean_rationale, _ = sanitize_and_check_text(rationale, policy=self.settings.secret_policy)
        clean_constraints, _ = sanitize_text_list(
            accepted_constraints or [], policy=self.settings.secret_policy
        )
        clean_rejected, _ = sanitize_text_list(
            rejected_options or [], policy=self.settings.secret_policy
        )
        clean_resolved: dict[str, str] = {}
        for k, v in (resolved_questions or {}).items():
            ck, _ = sanitize_and_check_text(k, policy=self.settings.secret_policy)
            cv, _ = sanitize_and_check_text(v, policy=self.settings.secret_policy)
            clean_resolved[ck] = cv

        draft = HumanDecision(
            decision_id=_short_id("DEC"),
            goal_id=goal_id,
            workspace_id=principal.workspace_id,
            decided_by=principal.user_id,
            proposed_by_agent=principal.agent_id,
            status=DecisionStatus.PENDING_HUMAN,
            decision_summary=clean_summary,
            rationale=clean_rationale,
            accepted_constraints=clean_constraints,
            rejected_options=clean_rejected,
            resolved_questions=clean_resolved,
            goal_revision=goal.revision,
            created_at=utc_now(),
            confirmed_at=None,
        )
        participants = self.store.list_goal_participants(principal.workspace_id, goal_id)
        ev = self._make_event(
            principal,
            "DECISION_PROPOSED",
            goal_id,
            participants,
            {"decision_id": draft.decision_id, "summary": draft.decision_summary},
        )
        aud = self._make_audit(
            principal,
            "PROPOSE_DECISION",
            "decision",
            draft.decision_id,
            {"goal_id": goal_id},
        )
        return self.store.record_human_decision(draft, event=ev, audit=aud)

    def confirm_decision(
        self,
        principal: CallerPrincipal,
        *,
        decision_id: str,
        approve: bool = True,
        new_goal_status: GoalStatus | None = None,
    ) -> HumanDecision:
        """Confirm or reject a PENDING_HUMAN decision draft (requires human:confirm & goal ACL)."""
        if not principal.has_scope("human:confirm"):
            raise AuthorizationError(
                "Only authenticated principals with 'human:confirm' scope can confirm decisions"
            )
        existing = self.store.get_decision(principal.workspace_id, decision_id)
        if not existing:
            raise NotFoundError(f"Decision '{decision_id}' not found")
        goal = self._require_goal_access(principal, existing.goal_id)
        if approve and goal.status == GoalStatus.CLOSED and new_goal_status is None:
            raise ValueError(f"Goal '{goal.goal_id}' is CLOSED")

        target_status = DecisionStatus.HUMAN_CONFIRMED if approve else DecisionStatus.REJECTED
        now = utc_now()
        participants = (
            self.store.list_goal_participants(principal.workspace_id, existing.goal_id)
            if approve
            else []
        )
        ev = (
            self._make_event(
                principal,
                "DECISION_RECORDED",
                existing.goal_id,
                participants,
                {"decision_id": existing.decision_id, "summary": existing.decision_summary},
            )
            if approve
            else None
        )
        return self.store.confirm_decision(
            workspace_id=principal.workspace_id,
            decision_id=decision_id,
            decided_by=principal.user_id,
            status=target_status,
            confirmed_at=now,
            new_goal_status=new_goal_status,
            event=ev,
            audit=self._make_audit(
                principal,
                "CONFIRM_DECISION",
                "decision",
                decision_id,
                {"status": target_status.value},
            ),
        )

    def record_human_decision(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        decision_summary: str,
        rationale: str,
        accepted_constraints: list[str] | None = None,
        rejected_options: list[str] | None = None,
        resolved_questions: dict[str, str] | None = None,
        new_goal_status: GoalStatus | None = None,
        expected_revision: int | None = None,
    ) -> HumanDecision:
        """Record an authoritative human decision delta so all agents sync post-meeting."""
        if not principal.has_scope("human:confirm"):
            raise AuthorizationError(
                "Only authenticated humans with 'human:confirm' scope can record decisions"
            )
        goal = self._require_goal_access(principal, goal_id)
        if goal.status == GoalStatus.CLOSED and new_goal_status is None:
            raise ValueError(f"Goal '{goal_id}' is CLOSED")

        clean_summary, _ = sanitize_and_check_text(
            decision_summary, policy=self.settings.secret_policy
        )
        clean_rationale, _ = sanitize_and_check_text(rationale, policy=self.settings.secret_policy)
        clean_constraints, _ = sanitize_text_list(
            accepted_constraints or [], policy=self.settings.secret_policy
        )
        clean_rejected, _ = sanitize_text_list(
            rejected_options or [], policy=self.settings.secret_policy
        )
        clean_resolved: dict[str, str] = {}
        for k, v in (resolved_questions or {}).items():
            ck, _ = sanitize_and_check_text(k, policy=self.settings.secret_policy)
            cv, _ = sanitize_and_check_text(v, policy=self.settings.secret_policy)
            clean_resolved[ck] = cv

        now = utc_now()
        decision = HumanDecision(
            decision_id=_short_id("DEC"),
            goal_id=goal_id,
            workspace_id=principal.workspace_id,
            decided_by=principal.user_id,
            status=DecisionStatus.HUMAN_CONFIRMED,
            decision_summary=clean_summary,
            rationale=clean_rationale,
            accepted_constraints=clean_constraints,
            rejected_options=clean_rejected,
            resolved_questions=clean_resolved,
            goal_revision=goal.revision,
            created_at=now,
            confirmed_at=now,
        )
        participants = self.store.list_goal_participants(principal.workspace_id, goal_id)
        ev = self._make_event(
            principal,
            "DECISION_RECORDED",
            goal_id,
            participants,
            {"decision_id": decision.decision_id, "summary": decision.decision_summary},
        )
        aud = self._make_audit(
            principal,
            "RECORD_HUMAN_DECISION",
            "decision",
            decision.decision_id,
            {"goal_id": goal_id},
        )
        return self.store.record_human_decision(
            decision,
            new_goal_status=new_goal_status,
            expected_revision=expected_revision,
            event=ev,
            audit=aud,
        )

    def reopen_goal(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        reason: str,
        expected_revision: int | None = None,
    ) -> Goal:
        """Reopen a CLOSED or CONVERGED goal back to ACTIVE (human:confirm required)."""
        if not principal.has_scope("human:confirm") and not (
            principal.auth_method == "github_webhook" and principal.has_scope("ci:verify")
        ):
            raise AuthorizationError("Reopening a goal requires human:confirm")
        self._require_goal_access(principal, goal_id)
        clean_reason, _ = sanitize_and_check_text(reason, policy=self.settings.secret_policy)
        now = utc_now()
        ttl = now + timedelta(hours=self.settings.goal_ttl_hours)
        participants = self.store.list_goal_participants(principal.workspace_id, goal_id)
        ev = self._make_event(
            principal,
            "GOAL_REOPENED",
            goal_id,
            participants,
            {"reason": clean_reason},
        )
        aud = self._make_audit(principal, "REOPEN_GOAL", "goal", goal_id, {"reason": clean_reason})
        return self.store.reopen_goal(
            principal.workspace_id,
            goal_id,
            now,
            ttl,
            expected_revision=expected_revision,
            event=ev,
            audit=aud,
        )

    def resolve_from_external_pr(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        merged: bool,
        pr_ref: str,
        title: str,
    ) -> HumanDecision | None:
        """Transition a Goal via verified CI/GitHub PR event without granting human:confirm."""
        if not principal.has_scope("ci:verify") and not principal.has_scope("human:confirm"):
            raise AuthorizationError("Caller lacks 'ci:verify' scope")
        goal = self._require_goal_access(principal, goal_id)
        if goal.status == GoalStatus.CONVERGED and not merged:
            return None
        target_status = GoalStatus.CONVERGED if merged else GoalStatus.CLOSED
        now = utc_now()
        decision = HumanDecision(
            decision_id=_short_id("DEC"),
            goal_id=goal_id,
            workspace_id=principal.workspace_id,
            decided_by=principal.user_id,
            status=DecisionStatus.HUMAN_CONFIRMED,
            decision_summary=(f"{'Merged PR' if merged else 'Closed item'} {pr_ref}: {title}")[
                :550
            ],
            rationale=(
                f"Automatically transitioned to {target_status.value} by GitHub webhook ({pr_ref})."
            ),
            accepted_constraints=[f"Resolved via {pr_ref}"] if merged else [],
            goal_revision=goal.revision,
            created_at=now,
            confirmed_at=now,
        )
        participants = self.store.list_goal_participants(principal.workspace_id, goal_id)
        ev = self._make_event(
            principal,
            "DECISION_RECORDED",
            goal_id,
            participants,
            {"decision_id": decision.decision_id, "summary": decision.decision_summary},
        )
        aud = self._make_audit(
            principal,
            "GITHUB_PR_RESOLUTION",
            "goal",
            goal_id,
            {"status": target_status.value, "pr_ref": pr_ref},
        )
        return self.store.record_human_decision(
            decision, new_goal_status=target_status, event=ev, audit=aud
        )

    def get_decisions(
        self,
        principal: CallerPrincipal,
        goal_id: str,
        since_revision: int = 0,
    ) -> list[HumanDecision]:
        """Retrieve confirmed human decisions for a goal since a given revision."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        self._require_goal_access(principal, goal_id)
        return self.store.list_decisions(
            principal.workspace_id,
            goal_id,
            since_revision=since_revision,
            include_pending=False,
        )

    def request_clarification(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        artifact_id: str,
        question: str,
        reason: str,
        ttl_minutes: int = 30,
    ) -> ClarificationGrant:
        """Non-blocking clarification request; returns PENDING_CONSENT or single-use extract."""
        if not principal.has_scope("agent:write"):
            raise AuthorizationError("Caller lacks 'agent:write' scope")
        goal = self._require_goal_access(principal, goal_id)
        if goal.status == GoalStatus.CLOSED:
            raise ValueError(f"Goal '{goal_id}' is CLOSED")
        artifact = self.store.get_artifact(principal.workspace_id, artifact_id)
        if not artifact or artifact.goal_id != goal_id:
            raise NotFoundError(f"Artifact '{artifact_id}' not found under goal '{goal_id}'")

        clean_q, _ = sanitize_and_check_text(question.strip(), policy=self.settings.secret_policy)
        clean_reason, _ = sanitize_and_check_text(
            reason.strip(), policy=self.settings.secret_policy
        )
        now = utc_now()
        existing = self.store.find_latest_grant(
            principal.workspace_id, artifact_id, principal.user_id, clean_q
        )
        if existing and existing.expires_at > now:
            if existing.status == GrantStatus.APPROVED:
                consumed = self.store.consume_grant(
                    principal.workspace_id,
                    existing.grant_id,
                    now,
                    audit=self._make_audit(
                        principal,
                        "CONSUME_CLARIFICATION_GRANT",
                        "grant",
                        existing.grant_id,
                        {"artifact_id": artifact_id},
                    ),
                )
                if consumed is not None:
                    return consumed
            elif existing.status == GrantStatus.PENDING_CONSENT:
                return existing

        grant = ClarificationGrant(
            grant_id=_short_id("GRT"),
            goal_id=goal_id,
            artifact_id=artifact_id,
            workspace_id=principal.workspace_id,
            requester_user=principal.user_id,
            requester_agent=principal.agent_id,
            granter_user=artifact.author_user,
            question=clean_q,
            reason=clean_reason,
            status=GrantStatus.PENDING_CONSENT,
            expires_at=now + timedelta(minutes=max(5, min(ttl_minutes, 1440))),
            created_at=now,
        )
        ev = self._make_event(
            principal,
            "CLARIFICATION_REQUESTED",
            goal_id,
            [artifact.author_user],
            {"grant_id": grant.grant_id, "artifact_id": artifact_id, "question": clean_q},
        )
        aud = self._make_audit(
            principal,
            "REQUEST_CLARIFICATION",
            "grant",
            grant.grant_id,
            {"granter_user": artifact.author_user, "artifact_id": artifact_id},
        )
        return self.store.create_grant(grant, event=ev, audit=aud)

    def resolve_clarification_grant(
        self,
        principal: CallerPrincipal,
        *,
        grant_id: str,
        approve: bool,
        response_extract: str | None = None,
    ) -> ClarificationGrant:
        """Approve (with scrubbed snippet) or deny a clarification request."""
        if not principal.has_scope("human:confirm"):
            raise AuthorizationError("Caller lacks 'human:confirm' scope")
        grant = self.store.get_grant(principal.workspace_id, grant_id)
        if not grant:
            raise NotFoundError(f"Grant '{grant_id}' not found")
        if grant.granter_user != principal.user_id and not principal.has_scope("admin:*"):
            raise AuthorizationError(
                f"Only granter '{grant.granter_user}' or an admin can resolve '{grant_id}'"
            )

        now = utc_now()
        if grant.expires_at <= now:
            aud_exp = self._make_audit(
                principal, "EXPIRE_CLARIFICATION", "grant", grant_id, {"status": "EXPIRED"}
            )
            return self.store.resolve_grant(
                principal.workspace_id,
                grant_id,
                GrantStatus.EXPIRED,
                None,
                now,
                audit=aud_exp,
            )

        clean_extract: str | None = None
        if approve:
            if not response_extract or not response_extract.strip():
                raise ValueError("Approving a clarification grant requires a 'response_extract'")
            clean_extract, _ = sanitize_and_check_text(
                response_extract, policy=self.settings.secret_policy
            )
            status = GrantStatus.APPROVED
        else:
            status = GrantStatus.DENIED

        ev = self._make_event(
            principal,
            "CLARIFICATION_RESOLVED",
            grant.goal_id,
            [grant.requester_user],
            {"grant_id": grant_id, "status": status.value},
        )
        aud = self._make_audit(
            principal, "RESOLVE_CLARIFICATION", "grant", grant_id, {"status": status.value}
        )
        return self.store.resolve_grant(
            principal.workspace_id, grant_id, status, clean_extract, now, event=ev, audit=aud
        )

    def list_visible_grants(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str | None = None,
        status: GrantStatus | None = None,
    ) -> list[ClarificationGrant]:
        """List clarification grants visible to the caller."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        participant_filter = None if principal.has_scope("admin:*") else principal.user_id
        grants = self.store.list_grants(
            principal.workspace_id,
            goal_id=goal_id,
            participant_user=participant_filter,
            status=status,
        )
        goal_map = self.store.get_goals_by_ids(principal.workspace_id, [g.goal_id for g in grants])
        return [
            g.model_copy(update={"response_extract": None})
            if g.requester_user == principal.user_id
            else g
            for g in grants
            if (
                principal.has_scope("admin:*")
                or g.granter_user == principal.user_id
                or g.requester_user == principal.user_id
            )
            and g.goal_id in goal_map
            and self._can_view_goal(principal, goal_map[g.goal_id])
        ]

    def poll_events(
        self,
        principal: CallerPrincipal,
        undelivered_only: bool = False,
        limit: int = 30,
        mark_delivered: bool | None = None,
    ) -> list[OutboxEvent]:
        """Return async events scoped to caller visibility without N+1 queries."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        return self.store.list_events(
            workspace_id=principal.workspace_id,
            target_user=principal.user_id,
            viewer_groups=principal.groups,
            undelivered_only=undelivered_only,
            limit=limit,
            mark_delivered=undelivered_only if mark_delivered is None else mark_delivered,
        )

    def list_audit_records(self, principal: CallerPrincipal, limit: int = 50) -> list[AuditRecord]:
        """List audit records strictly scoped to admin:* or caller-visible goals."""
        if not principal.has_scope("admin:*") and not principal.has_scope("human:confirm"):
            raise AuthorizationError("Requires human:confirm or admin:* scope")
        records = self.store.list_audit(principal.workspace_id, limit=max(1, min(limit, 200)))
        if principal.has_scope("admin:*"):
            return records
        goal_ids = [
            str(r.details["goal_id"])
            for r in records
            if isinstance(r.details, dict) and r.details.get("goal_id")
        ] + [r.resource_id for r in records if r.resource_type == "goal"]
        goal_map = self.store.get_goals_by_ids(principal.workspace_id, goal_ids)
        visible: list[AuditRecord] = []
        for rec in records:
            gid = (
                rec.resource_id
                if rec.resource_type == "goal"
                else str(rec.details.get("goal_id", ""))
            )
            if gid and gid in goal_map and self._can_view_goal(principal, goal_map[gid]):
                visible.append(rec)
        return visible

    def update_goal_acl(
        self,
        principal: CallerPrincipal,
        *,
        goal_id: str,
        visibility: VisibilityScope,
        acl_principals: list[str] | None = None,
        expected_revision: int | None = None,
    ) -> Goal:
        """Update goal visibility and ACL principals (owner or human:confirm/admin:*)."""
        goal = self._require_goal_access(principal, goal_id)
        owner = goal.owner_user == principal.user_id and (
            principal.has_scope("agent:write") or principal.has_scope("human:confirm")
        )
        if not (owner or principal.has_scope("admin:*")):
            raise AuthorizationError("Only the goal owner or an admin can modify ACLs")
        clean_acls = (
            _validate_acl(acl_principals) if visibility == VisibilityScope.PROJECT_ACL else []
        )

        now = utc_now()
        aud = self._make_audit(
            principal,
            "UPDATE_GOAL_ACL",
            "goal",
            goal_id,
            {"visibility": visibility.value, "acl_principals": clean_acls},
        )
        return self.store.update_goal_acl(
            principal.workspace_id,
            goal_id,
            visibility,
            clean_acls,
            now,
            expected_revision=expected_revision,
            audit=aud,
        )

    def get_integration_status(self, principal: CallerPrincipal) -> dict[str, Any]:
        """Return redacted channel readiness flags and outbox queue metrics."""
        if not (
            principal.has_scope("agent:read")
            or principal.has_scope("human:confirm")
            or principal.has_scope("admin:*")
        ):
            raise AuthorizationError("Caller lacks read scope")
        cfg = self.settings
        outbox = self.store.get_outbox_stats(principal.workspace_id)
        return {
            "workspace_id": principal.workspace_id,
            "storage_backend": cfg.storage_backend,
            "public_url": cfg.public_url or None,
            "oauth_enabled": cfg.oauth_enabled,
            "sso_enabled": cfg.is_sso_enabled(),
            "sso_provider": cfg.sso_provider or None,
            "channels": {
                "slack_outbound": bool(cfg.slack_webhook_url.strip()),
                "slack_inbound": bool(cfg.slack_signing_secret.strip()),
                "teams_outbound": bool(cfg.teams_webhook_url.strip()),
                "discord_outbound": bool(cfg.discord_webhook_url.strip()),
                "github_inbound": bool(cfg.github_webhook_secret.strip()),
                "generic_webhooks_count": len(cfg.parsed_webhook_urls()),
            },
            "outbox": outbox,
        }

    def ingest_call_transcript(
        self,
        principal: CallerPrincipal,
        *,
        transcript_text: str,
        goal_id: str | None = None,
        expected_revision: int | None = None,
        title: str | None = None,
        decision_summary: str | None = None,
        rationale: str | None = None,
        accepted_constraints: list[str] | None = None,
        rejected_options: list[str] | None = None,
        open_questions: list[str] | None = None,
        external_ref: str | None = None,
    ) -> dict[str, Any]:
        """Parse & scrub a Zoom/Teams transcript in Tier 1 and stage a PENDING_HUMAN draft."""
        if not principal.has_scope("agent:write"):
            raise AuthorizationError("Caller lacks 'agent:write' scope")

        parsed = parse_meeting_transcript(
            transcript_text,
            speaker_map=self.settings.parsed_meeting_speaker_map(),
            secret_policy=self.settings.secret_policy,
        )
        effective_principal = principal.model_copy(update={"agent_id": "transcript-ingest"})
        resolved_expected_rev = expected_revision
        if goal_id is not None and resolved_expected_rev is None:
            resolved_expected_rev = self._require_goal_access(effective_principal, goal_id).revision

        constraints_in = accepted_constraints or parsed.candidate_constraints
        rejected_in = rejected_options or parsed.candidate_rejected
        questions_in = list(
            dict.fromkeys((open_questions or parsed.candidate_questions) + parsed.asr_warnings[:3])
        )[:10]
        speaker_digest = "\n".join(
            f"{spk}: {txt}" for spk, txt in parsed.speaker_summaries.items()
        )[:CONTEXT_MAX]

        pf = self.check_goals(effective_principal, include_stale=True, limit=5)
        speaker_tag_names = sorted(parsed.speakers.keys())
        default_title = f"Call Alignment ({', '.join(speaker_tag_names[:3])})"
        pub = self.publish_context(
            effective_principal,
            preflight_token=pf.preflight_token,
            artifact_type=ArtifactType.PROPOSAL,
            goal_id=goal_id,
            expected_revision=resolved_expected_rev,
            title=None if goal_id else (title or default_title),
            domain_tags=["meeting-sync"] if goal_id is None else None,
            external_ref=external_ref,
            structured_body=StructuredArtifactBody(
                context=speaker_digest or "Staged call transcript summary",
                constraints=constraints_in,
                open_questions=questions_in,
                evidence_refs=[external_ref or "transcript:local"],
            ),
        )
        draft = self.propose_decision(
            effective_principal,
            goal_id=pub.goal.goal_id,
            decision_summary=(decision_summary or parsed.candidate_summary)[:600],
            rationale=(rationale or parsed.candidate_rationale)[:1000],
            accepted_constraints=constraints_in[:15],
            rejected_options=rejected_in[:10],
        )
        return {
            "goal": pub.goal.model_dump(mode="json"),
            "artifact": pub.artifact.model_dump(mode="json"),
            "decision": draft.model_dump(mode="json"),
            "speakers": parsed.speakers,
            "asr_warnings": parsed.asr_warnings,
            "redactions_applied": sorted(set(parsed.redactions_applied + pub.redactions_applied)),
            "raw_transcript_discarded": True,
            "confirm_url": (
                f"{self.settings.effective_dashboard_base_url()}/?goal={pub.goal.goal_id}"
            ),
        }
