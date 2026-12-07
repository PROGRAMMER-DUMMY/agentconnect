"""Storage protocol and shared domain exceptions."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol

from agentconnect.models import (
    Artifact,
    AuditRecord,
    ClarificationGrant,
    CritiqueEntry,
    Goal,
    GoalStatus,
    GrantStatus,
    HumanDecision,
    OutboxEvent,
    VerificationState,
)


class NotFoundError(LookupError):
    """Raised when a requested Goal, Artifact, or Grant does not exist."""


class AuthorizationError(PermissionError):
    """Raised when a caller lacks RBAC or ACL visibility for a resource."""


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

    def decay_stale_goals(self, workspace_id: str, now: datetime) -> int: ...

    def search_goals(
        self,
        workspace_id: str,
        query: str | None,
        tags: list[str] | None,
        include_stale: bool,
        limit: int,
    ) -> list[Goal]: ...

    def list_active_goals(self, workspace_id: str) -> list[Goal]: ...

    def get_goal(self, workspace_id: str, goal_id: str) -> Goal | None: ...

    def create_goal_and_artifact(self, goal: Goal, artifact: Artifact) -> tuple[Goal, Artifact]: ...

    def update_goal_and_add_artifact(
        self,
        workspace_id: str,
        goal_id: str,
        expected_revision: int,
        summary: str | None,
        domain_tags: list[str] | None,
        ttl_expires_at: datetime,
        artifact: Artifact,
    ) -> tuple[Goal, Artifact]: ...

    def list_artifacts(self, workspace_id: str, goal_id: str) -> list[Artifact]: ...

    def get_artifact(self, workspace_id: str, artifact_id: str) -> Artifact | None: ...

    def confirm_artifact(
        self,
        workspace_id: str,
        artifact_id: str,
        target_state: VerificationState,
        confirmed_by: str,
        confirmed_at: datetime,
        expected_revision: int | None = None,
    ) -> Artifact: ...

    def add_critique(
        self, critique: CritiqueEntry, max_rounds: int
    ) -> tuple[CritiqueEntry, bool]: ...

    def list_critiques(self, workspace_id: str, goal_id: str) -> list[CritiqueEntry]: ...

    def record_human_decision(
        self,
        decision: HumanDecision,
        new_goal_status: GoalStatus | None = None,
    ) -> HumanDecision: ...

    def list_decisions(
        self, workspace_id: str, goal_id: str, since_revision: int = 0
    ) -> list[HumanDecision]: ...

    def create_grant(self, grant: ClarificationGrant) -> ClarificationGrant: ...

    def get_grant(self, workspace_id: str, grant_id: str) -> ClarificationGrant | None: ...

    def find_latest_grant(
        self, workspace_id: str, artifact_id: str, requester_user: str
    ) -> ClarificationGrant | None: ...

    def resolve_grant(
        self,
        workspace_id: str,
        grant_id: str,
        status: GrantStatus,
        response_extract: str | None,
        resolved_at: datetime,
    ) -> ClarificationGrant: ...

    def consume_grant(self, workspace_id: str, grant_id: str) -> ClarificationGrant: ...

    def append_event(self, event: OutboxEvent) -> OutboxEvent: ...

    def list_events(
        self,
        workspace_id: str,
        target_user: str | None = None,
        undelivered_only: bool = False,
        limit: int = 50,
    ) -> list[OutboxEvent]: ...

    def mark_event_delivered(
        self, event_id: str, delivered: bool, error: str | None = None
    ) -> None: ...

    def append_audit(self, record: AuditRecord) -> None: ...

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditRecord]: ...
