"""Storage protocol and shared domain exceptions."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol

from agentconnect.models import (
    Artifact,
    AuditRecord,
    ClarificationGrant,
    CritiqueEntry,
    DecisionStatus,
    Goal,
    GoalStatus,
    GrantStatus,
    HumanDecision,
    HumanOpinion,
    OutboxEvent,
    OutboxStatus,
    VerificationState,
    VisibilityScope,
)


class NotFoundError(LookupError):
    """Raised when a requested Goal, Artifact, Critique, Decision, or Grant does not exist."""


class AuthorizationError(PermissionError):
    """Raised when a caller lacks RBAC or ACL visibility for a resource."""


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused with a different request payload."""


class RevisionConflictError(RuntimeError):
    """Raised on optimistic concurrency conflict (expected_revision mismatch)."""

    def __init__(
        self,
        resource_id: str,
        expected_revision: int,
        current_revision: int,
        current_snapshot: dict[str, Any] | None = None,
    ) -> None:
        self.resource_id = resource_id
        self.expected_revision = expected_revision
        self.current_revision = current_revision
        self.current_snapshot = current_snapshot or {}
        super().__init__(
            f"Revision conflict on {resource_id}: expected {expected_revision}, "
            f"current is {current_revision}. Re-read and reconcile before retrying."
        )


class StorageBackend(Protocol):
    """Persistence contract implemented by SQLite and PostgreSQL backends."""

    def init_schema(self) -> None: ...

    def ping(self) -> None: ...

    def close(self) -> None: ...

    def decay_stale_goals(self, workspace_id: str, now: datetime, limit: int = 200) -> int: ...

    def search_goals(
        self,
        workspace_id: str,
        query: str | None,
        tags: list[str] | None,
        include_stale: bool,
        limit: int,
        *,
        statuses: list[GoalStatus] | None = None,
        viewer_user: str | None = None,
        viewer_groups: list[str] | None = None,
    ) -> list[Goal]: ...

    def list_active_goals(self, workspace_id: str, limit: int = 100) -> list[Goal]: ...

    def get_goal(self, workspace_id: str, goal_id: str) -> Goal | None: ...

    def get_goals_by_ids(self, workspace_id: str, goal_ids: list[str]) -> dict[str, Goal]: ...

    def get_goal_by_external_ref(self, workspace_id: str, external_ref: str) -> Goal | None: ...

    def reopen_goal(
        self,
        workspace_id: str,
        goal_id: str,
        updated_at: datetime,
        ttl_expires_at: datetime,
        *,
        expected_revision: int | None = None,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> Goal: ...

    def update_goal_acl(
        self,
        workspace_id: str,
        goal_id: str,
        visibility: VisibilityScope,
        acl_principals: list[str],
        updated_at: datetime,
        *,
        expected_revision: int | None = None,
        audit: AuditRecord | None = None,
    ) -> Goal: ...

    def create_goal_and_artifact(
        self,
        goal: Goal,
        artifact: Artifact,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
        idempotency_key: str | None = None,
        request_hash: str | None = None,
    ) -> tuple[Goal, Artifact, bool]: ...

    def update_goal_and_add_artifact(
        self,
        workspace_id: str,
        goal_id: str,
        expected_revision: int,
        summary: str | None,
        domain_tags: list[str] | None,
        ttl_expires_at: datetime,
        artifact: Artifact,
        *,
        allow_converged: bool = False,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
        idempotency_key: str | None = None,
        request_hash: str | None = None,
    ) -> tuple[Goal, Artifact, bool]: ...

    def list_artifacts(
        self, workspace_id: str, goal_id: str, limit: int = 100
    ) -> list[Artifact]: ...

    def get_artifact(self, workspace_id: str, artifact_id: str) -> Artifact | None: ...

    def list_goal_participants(self, workspace_id: str, goal_id: str) -> list[str]: ...

    def confirm_artifact(
        self,
        workspace_id: str,
        artifact_id: str,
        target_state: VerificationState,
        confirmed_by: str,
        confirmed_at: datetime,
        expected_revision: int | None = None,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> Artifact: ...

    def add_critique(
        self,
        critique: CritiqueEntry,
        max_rounds: int,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
        idempotency_key: str | None = None,
        request_hash: str | None = None,
    ) -> tuple[CritiqueEntry, bool, bool]: ...

    def get_critique(self, workspace_id: str, critique_id: str) -> CritiqueEntry | None: ...

    def acknowledge_critique(
        self,
        workspace_id: str,
        critique_id: str,
        acknowledged_by: str,
        acknowledged_at: datetime,
        *,
        audit: AuditRecord | None = None,
    ) -> CritiqueEntry: ...

    def list_critiques(
        self, workspace_id: str, goal_id: str, limit: int = 100
    ) -> list[CritiqueEntry]: ...

    def set_human_opinion(
        self,
        opinion: HumanOpinion,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> HumanOpinion: ...

    def list_human_opinions(
        self, workspace_id: str, goal_id: str, limit: int = 100
    ) -> list[HumanOpinion]: ...

    def record_human_decision(
        self,
        decision: HumanDecision,
        new_goal_status: GoalStatus | None = None,
        expected_revision: int | None = None,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> HumanDecision: ...

    def get_decision(self, workspace_id: str, decision_id: str) -> HumanDecision | None: ...

    def confirm_decision(
        self,
        workspace_id: str,
        decision_id: str,
        decided_by: str,
        status: DecisionStatus,
        confirmed_at: datetime,
        new_goal_status: GoalStatus | None = None,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> HumanDecision: ...

    def review_summaries(self, workspace_id: str, goal_ids: list[str]) -> list[dict[str, Any]]: ...

    def list_decisions(
        self,
        workspace_id: str,
        goal_id: str,
        since_revision: int = 0,
        *,
        include_pending: bool = False,
        limit: int = 100,
    ) -> list[HumanDecision]: ...

    def create_grant(
        self,
        grant: ClarificationGrant,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> ClarificationGrant: ...

    def get_grant(self, workspace_id: str, grant_id: str) -> ClarificationGrant | None: ...

    def find_latest_grant(
        self, workspace_id: str, artifact_id: str, requester_user: str, question: str
    ) -> ClarificationGrant | None: ...

    def list_grants(
        self,
        workspace_id: str,
        *,
        goal_id: str | None = None,
        granter_user: str | None = None,
        participant_user: str | None = None,
        status: GrantStatus | None = None,
        limit: int = 50,
    ) -> list[ClarificationGrant]: ...

    def resolve_grant(
        self,
        workspace_id: str,
        grant_id: str,
        status: GrantStatus,
        response_extract: str | None,
        resolved_at: datetime,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> ClarificationGrant: ...

    def consume_grant(
        self,
        workspace_id: str,
        grant_id: str,
        now: datetime,
        *,
        audit: AuditRecord | None = None,
    ) -> ClarificationGrant | None: ...

    def append_event(self, event: OutboxEvent) -> OutboxEvent: ...

    def list_events(
        self,
        workspace_id: str,
        target_user: str | None = None,
        undelivered_only: bool = False,
        limit: int = 50,
        *,
        viewer_groups: list[str] | None = None,
        mark_delivered: bool = False,
    ) -> list[OutboxEvent]: ...

    def claim_pending_events(
        self,
        workspace_id: str,
        worker_id: str,
        now: datetime,
        lease_seconds: int = 30,
        limit: int = 25,
    ) -> list[OutboxEvent]: ...

    def record_webhook_delivery_attempt(
        self,
        event_id: str,
        worker_id: str,
        status: OutboxStatus,
        next_attempt_at: datetime | None,
        error: str | None = None,
    ) -> None: ...

    def is_target_delivered(self, event_id: str, target_url: str) -> bool: ...

    def mark_target_delivered(
        self, event_id: str, target_url: str, delivered_at: datetime
    ) -> None: ...

    def get_outbox_stats(self, workspace_id: str) -> dict[str, int]: ...

    def append_audit(self, record: AuditRecord) -> None: ...

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditRecord]: ...

    def register_replay_nonce(
        self, namespace: str, nonce_key: str, expires_at: datetime, now: datetime
    ) -> bool: ...

    def revoke_oauth_client(
        self, client_id: str, user_id: str | None = None
    ) -> tuple[int, int]: ...

    def put_oauth_record(
        self,
        namespace: str,
        record_key: str,
        payload: dict[str, Any],
        expires_at: datetime | None = None,
    ) -> None: ...

    def get_oauth_record(
        self,
        namespace: str,
        record_key: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None: ...

    def consume_oauth_record(
        self,
        namespace: str,
        record_key: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None: ...

    def list_oauth_records(
        self,
        namespace: str,
        now: datetime | None = None,
        limit: int = 100,
    ) -> list[tuple[str, dict[str, Any], datetime | None]]: ...

    def purge_retention(
        self,
        now: datetime,
        *,
        event_retention_days: int = 14,
        audit_retention_days: int = 90,
    ) -> int: ...
