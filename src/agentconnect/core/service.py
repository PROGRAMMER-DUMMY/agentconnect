"""Core domain service enforcing security, concurrency, RBAC, and workflow invariants."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from agentconnect.config import Settings
from agentconnect.core.diff import build_conflict_diff
from agentconnect.core.vocab import find_similar_goals, normalize_tags
from agentconnect.models import (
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
    Goal,
    GoalMatchSummary,
    GoalStatus,
    GrantStatus,
    HumanDecision,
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


def _short_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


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
            return principal.user_id in allowed or bool(set(principal.groups) & allowed)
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

    def _goal_participants(self, goal: Goal) -> list[str]:
        artifacts = self.store.list_artifacts(goal.workspace_id, goal.goal_id)
        return sorted({goal.owner_user} | {a.author_user for a in artifacts})

    def _audit(
        self,
        principal: CallerPrincipal,
        action: str,
        resource_type: str,
        resource_id: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.store.append_audit(
            AuditRecord(
                audit_id=_short_id("AUD"),
                workspace_id=principal.workspace_id,
                actor_user=principal.user_id,
                actor_agent=principal.agent_id,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                details=details or {},
                created_at=utc_now(),
            )
        )

    def _emit_event(
        self,
        principal: CallerPrincipal,
        event_type: str,
        goal_id: str,
        target_users: list[str],
        payload: dict[str, Any],
    ) -> OutboxEvent:
        targets = [u for u in dict.fromkeys(target_users) if u != principal.user_id]
        event = OutboxEvent(
            event_id=_short_id("EVT"),
            workspace_id=principal.workspace_id,
            event_type=event_type,
            goal_id=goal_id,
            actor_user=principal.user_id,
            target_users=targets,
            payload=payload,
            created_at=utc_now(),
        )
        return self.store.append_event(event)

    def check_goals(
        self,
        principal: CallerPrincipal,
        query: str | None = None,
        tags: list[str] | None = None,
        include_stale: bool = True,
        limit: int = 10,
    ) -> CheckGoalsResult:
        """Run pre-flight search on the Goal Board and issue a preflight_token."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")

        now = utc_now()
        decayed = self.store.decay_stale_goals(principal.workspace_id, now)
        norm_tags = normalize_tags(tags or [], limit=6) if tags else None

        candidates = self.store.search_goals(
            workspace_id=principal.workspace_id,
            query=query,
            tags=norm_tags,
            include_stale=include_stale,
            limit=max(1, min(limit, 25)),
        )
        visible = [g for g in candidates if self._can_view_goal(principal, g)]

        # Enforce approximate response token budget (4 chars ~ 1 token).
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
        norm_tags = normalize_tags(domain_tags or clean_keywords_raw or ["general"], limit=5)
        if not norm_tags:
            norm_tags = ["general"]

        now = utc_now()
        ttl_expires = now + timedelta(hours=self.settings.goal_ttl_hours)

        clean_summary: str | None = None
        if summary is not None:
            clean_summary, sum_findings = sanitize_and_check_text(
                summary, policy=self.settings.secret_policy
            )
            redactions.extend(sum_findings)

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

        similar_warning: list[GoalMatchSummary] = []

        if goal_id is None:
            if not title or len(title.strip()) < 3:
                raise ValueError("Creating a new goal requires a 'title' (min 3 characters)")
            clean_title, title_findings = sanitize_and_check_text(
                title.strip(), policy=self.settings.secret_policy
            )
            redactions.extend(title_findings)

            effective_summary = clean_summary or clean_body.context[:240]
            existing_visible = [
                g
                for g in self.store.list_active_goals(principal.workspace_id)
                if self._can_view_goal(principal, g)
            ]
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
                acl_principals=list(dict.fromkeys(acl_principals or [])),
                status=GoalStatus.ACTIVE,
                revision=1,
                ttl_expires_at=ttl_expires,
                external_ref=external_ref,
                created_at=now,
                updated_at=now,
            )
            created_goal, created_art = self.store.create_goal_and_artifact(goal, artifact)
            self._emit_event(
                principal,
                "GOAL_CREATED",
                created_goal.goal_id,
                ["*"],
                {"title": created_goal.title, "artifact_id": created_art.artifact_id},
            )
            self._audit(
                principal,
                "CREATE_GOAL_ARTIFACT",
                "goal",
                created_goal.goal_id,
                {
                    "artifact_id": created_art.artifact_id,
                    "redactions": sorted(set(redactions)),
                },
            )
            return PublishResult(
                goal=created_goal,
                artifact=created_art,
                similar_goals_warning=similar_warning,
                redactions_applied=sorted(set(redactions)),
            )

        # Updating an existing goal requires optimistic concurrency control.
        existing_goal = self._require_goal_access(principal, goal_id)
        if expected_revision is None:
            raise ValueError(
                f"Updating existing goal '{goal_id}' requires 'expected_revision' "
                f"(current revision is {existing_goal.revision})."
            )

        updated_goal, created_art = self.store.update_goal_and_add_artifact(
            workspace_id=principal.workspace_id,
            goal_id=goal_id,
            expected_revision=expected_revision,
            summary=clean_summary,
            domain_tags=norm_tags if domain_tags else None,
            ttl_expires_at=ttl_expires,
            artifact=artifact,
        )
        participants = self._goal_participants(updated_goal)
        self._emit_event(
            principal,
            "ARTIFACT_PUBLISHED",
            updated_goal.goal_id,
            participants,
            {
                "artifact_id": created_art.artifact_id,
                "type": created_art.type.value,
                "goal_revision": updated_goal.revision,
            },
        )
        self._audit(
            principal,
            "PUBLISH_ARTIFACT",
            "artifact",
            created_art.artifact_id,
            {
                "goal_id": updated_goal.goal_id,
                "goal_revision": updated_goal.revision,
                "redactions": sorted(set(redactions)),
            },
        )
        return PublishResult(
            goal=updated_goal,
            artifact=created_art,
            similar_goals_warning=[],
            redactions_applied=sorted(set(redactions)),
        )

    def compare_goal(self, principal: CallerPrincipal, goal_id: str) -> ConflictDiff:
        """Produce a side-by-side comparison of constraints, options, and human opinions."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        goal = self._require_goal_access(principal, goal_id)
        artifacts = self.store.list_artifacts(principal.workspace_id, goal_id)
        critiques = self.store.list_critiques(principal.workspace_id, goal_id)
        decisions = self.store.list_decisions(principal.workspace_id, goal_id, since_revision=0)
        return build_conflict_diff(goal, artifacts, critiques, decisions)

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
    ) -> tuple[CritiqueEntry, bool]:
        """Post an evidence-backed critique/query capped at max_critique_rounds."""
        if not principal.has_scope("agent:write"):
            raise AuthorizationError("Caller lacks 'agent:write' scope")
        goal = self._require_goal_access(principal, goal_id)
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
        stored, escalated = self.store.add_critique(
            entry, max_rounds=self.settings.max_critique_rounds
        )
        participants = self._goal_participants(goal)
        self._emit_event(
            principal,
            "DISPUTED_NEEDS_HUMAN" if escalated else "CRITIQUE_POSTED",
            goal_id,
            participants,
            {
                "critique_id": stored.critique_id,
                "artifact_id": artifact_id,
                "round_number": stored.round_number,
                "status": stored.status.value,
            },
        )
        self._audit(
            principal,
            "POST_CRITIQUE",
            "critique",
            stored.critique_id,
            {"goal_id": goal_id, "escalated": escalated},
        )
        return stored, escalated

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

        updated = self.store.confirm_artifact(
            workspace_id=principal.workspace_id,
            artifact_id=artifact_id,
            target_state=target_state,
            confirmed_by=principal.user_id,
            confirmed_at=utc_now(),
            expected_revision=expected_revision,
        )
        self._emit_event(
            principal,
            "ARTIFACT_CONFIRMED",
            goal.goal_id,
            self._goal_participants(goal),
            {"artifact_id": artifact_id, "verification_state": target_state.value},
        )
        self._audit(
            principal,
            "CONFIRM_ARTIFACT",
            "artifact",
            artifact_id,
            {"target_state": target_state.value},
        )
        return updated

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
    ) -> HumanDecision:
        """Record an authoritative human decision delta so all agents sync post-meeting."""
        if not principal.has_scope("human:confirm"):
            raise AuthorizationError(
                "Only authenticated humans with 'human:confirm' scope can record decisions"
            )
        goal = self._require_goal_access(principal, goal_id)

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

        decision = HumanDecision(
            decision_id=_short_id("DEC"),
            goal_id=goal_id,
            workspace_id=principal.workspace_id,
            decided_by=principal.user_id,
            decision_summary=clean_summary,
            rationale=clean_rationale,
            accepted_constraints=clean_constraints,
            rejected_options=clean_rejected,
            resolved_questions=clean_resolved,
            goal_revision=goal.revision,
            created_at=utc_now(),
        )
        stored = self.store.record_human_decision(decision, new_goal_status=new_goal_status)
        self._emit_event(
            principal,
            "DECISION_RECORDED",
            goal_id,
            self._goal_participants(goal),
            {
                "decision_id": stored.decision_id,
                "goal_revision": stored.goal_revision,
                "summary": stored.decision_summary,
            },
        )
        self._audit(
            principal,
            "RECORD_HUMAN_DECISION",
            "decision",
            stored.decision_id,
            {"goal_id": goal_id, "goal_revision": stored.goal_revision},
        )
        return stored

    def get_decisions(
        self,
        principal: CallerPrincipal,
        goal_id: str,
        since_revision: int = 0,
    ) -> list[HumanDecision]:
        """Retrieve human decisions for a goal since a given revision."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        self._require_goal_access(principal, goal_id)
        return self.store.list_decisions(
            principal.workspace_id, goal_id, since_revision=since_revision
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
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        self._require_goal_access(principal, goal_id)
        artifact = self.store.get_artifact(principal.workspace_id, artifact_id)
        if not artifact or artifact.goal_id != goal_id:
            raise NotFoundError(f"Artifact '{artifact_id}' not found under goal '{goal_id}'")

        now = utc_now()
        existing = self.store.find_latest_grant(
            principal.workspace_id, artifact_id, principal.user_id
        )
        if existing and existing.expires_at > now:
            if existing.status == GrantStatus.APPROVED:
                consumed = self.store.consume_grant(principal.workspace_id, existing.grant_id)
                self._audit(
                    principal,
                    "CONSUME_CLARIFICATION_GRANT",
                    "grant",
                    consumed.grant_id,
                    {"artifact_id": artifact_id},
                )
                return consumed
            if existing.status == GrantStatus.PENDING_CONSENT:
                return existing

        clean_q, _ = sanitize_and_check_text(question, policy=self.settings.secret_policy)
        clean_reason, _ = sanitize_and_check_text(reason, policy=self.settings.secret_policy)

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
        created = self.store.create_grant(grant)
        self._emit_event(
            principal,
            "CLARIFICATION_REQUESTED",
            goal_id,
            [artifact.author_user],
            {"grant_id": created.grant_id, "artifact_id": artifact_id, "question": clean_q},
        )
        self._audit(
            principal,
            "REQUEST_CLARIFICATION",
            "grant",
            created.grant_id,
            {"granter_user": artifact.author_user, "artifact_id": artifact_id},
        )
        return created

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
            return self.store.resolve_grant(
                principal.workspace_id, grant_id, GrantStatus.EXPIRED, None, now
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

        resolved = self.store.resolve_grant(
            principal.workspace_id, grant_id, status, clean_extract, now
        )
        self._emit_event(
            principal,
            "CLARIFICATION_RESOLVED",
            grant.goal_id,
            [grant.requester_user],
            {"grant_id": grant_id, "status": status.value},
        )
        self._audit(
            principal,
            "RESOLVE_CLARIFICATION",
            "grant",
            grant_id,
            {"status": status.value},
        )
        return resolved

    def poll_events(
        self,
        principal: CallerPrincipal,
        undelivered_only: bool = False,
        limit: int = 30,
    ) -> list[OutboxEvent]:
        """Return async events scoped to caller visibility."""
        if not principal.has_scope("agent:read"):
            raise AuthorizationError("Caller lacks 'agent:read' scope")
        events = self.store.list_events(
            workspace_id=principal.workspace_id,
            target_user=principal.user_id,
            undelivered_only=undelivered_only,
            limit=limit,
        )
        scoped: list[OutboxEvent] = []
        for evt in events:
            goal = self.store.get_goal(principal.workspace_id, evt.goal_id)
            if goal and self._can_view_goal(principal, goal):
                scoped.append(evt)
        return scoped
