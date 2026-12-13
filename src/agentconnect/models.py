"""Canonical Pydantic models, HTTP request schemas, and protocol types."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, Field, field_validator, model_validator


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def ensure_utc(dt: datetime) -> datetime:
    """Normalize naive or offset-aware datetimes to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


UtcDateTime = Annotated[datetime, AfterValidator(ensure_utc)]


class VisibilityScope(StrEnum):
    """Access visibility for Goal Board entries."""

    TEAM_PUBLIC = "TEAM_PUBLIC"
    PROJECT_ACL = "PROJECT_ACL"
    PRIVATE_ONLY = "PRIVATE_ONLY"


class GoalStatus(StrEnum):
    """Lifecycle status of a Goal Board entry."""

    ACTIVE = "ACTIVE"
    STALE = "STALE"
    CONVERGED = "CONVERGED"
    CLOSED = "CLOSED"


class ArtifactType(StrEnum):
    """Structured artifact types exchanged in Tier 2."""

    PROBLEM_SPEC = "PROBLEM_SPEC"
    PROPOSAL = "PROPOSAL"
    VERIFICATION = "VERIFICATION"


class VerificationState(StrEnum):
    """Trust/verification state preventing hallucinated authority."""

    AGENT_HYPOTHESIS = "AGENT_HYPOTHESIS"
    HUMAN_CONFIRMED = "HUMAN_CONFIRMED"
    CI_VERIFIED = "CI_VERIFIED"


class CritiqueKind(StrEnum):
    """Typed peer-review message classification."""

    QUERY = "QUERY"
    ALTERNATIVE = "ALTERNATIVE"
    CRITIQUE = "CRITIQUE"


class CritiqueStatus(StrEnum):
    """Bounded convergence status of critique threads."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    DISPUTED_NEEDS_HUMAN = "DISPUTED_NEEDS_HUMAN"


class DecisionStatus(StrEnum):
    """Authority lifecycle for decisions (agents can only propose PENDING_HUMAN)."""

    PENDING_HUMAN = "PENDING_HUMAN"
    HUMAN_CONFIRMED = "HUMAN_CONFIRMED"
    REJECTED = "REJECTED"


class GrantStatus(StrEnum):
    """Non-blocking clarification/consent grant lifecycle."""

    PENDING_CONSENT = "PENDING_CONSENT"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"


class OutboxStatus(StrEnum):
    """Background webhook outbox lifecycle."""

    PENDING = "PENDING"
    DELIVERED = "DELIVERED"
    DEAD_LETTER = "DEAD_LETTER"


class CallerPrincipal(BaseModel):
    """Authenticated caller identity derived strictly from credentials, never tool args."""

    user_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(default="agent-unknown", min_length=1, max_length=96)
    workspace_id: str = Field(default="team-default", min_length=1, max_length=64)
    groups: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=lambda: ["agent:read", "agent:write"])
    auth_method: str = "token"

    def has_scope(self, scope: str) -> bool:
        """Check whether caller holds the required RBAC scope or wildcard admin."""
        return scope in self.scopes or "admin:*" in self.scopes


CONTEXT_MAX = 1500
ITEM_MAX = 240


class StructuredArtifactBody(BaseModel):
    """Strict, dense schema enforcing structured exchange without prose bloat."""

    context: str = Field(min_length=1, max_length=CONTEXT_MAX)
    constraints: list[str] = Field(default_factory=list, max_length=15)
    assumptions: list[str] = Field(default_factory=list, max_length=15)
    proposed_option: str | None = Field(default=None, max_length=1200)
    open_questions: list[str] = Field(default_factory=list, max_length=10)
    human_opinion: str | None = Field(
        default=None,
        max_length=1000,
        description="Explicit human stance, risk preference, or judgment note.",
    )
    evidence_refs: list[str] = Field(default_factory=list, max_length=15)

    @field_validator("constraints", "assumptions", "open_questions", "evidence_refs")
    @classmethod
    def _validate_item_lengths(cls, items: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in items:
            s = item.strip()
            if not s:
                continue
            if len(s) > ITEM_MAX:
                raise ValueError(f"List entry exceeds maximum length of {ITEM_MAX} characters")
            cleaned.append(s)
        return cleaned


class Goal(BaseModel):
    """Shared Goal Board entry tracking active team investigations."""

    goal_id: str
    workspace_id: str
    origin_node: str
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(min_length=3, max_length=500)
    owner_user: str
    owner_agent: str
    domain_tags: list[str] = Field(min_length=1, max_length=6)
    visibility: VisibilityScope = VisibilityScope.TEAM_PUBLIC
    acl_principals: list[str] = Field(default_factory=list)
    status: GoalStatus = GoalStatus.ACTIVE
    revision: int = 1
    ttl_expires_at: UtcDateTime
    external_ref: str | None = None
    created_at: UtcDateTime
    updated_at: UtcDateTime


class Artifact(BaseModel):
    """Curated, secret-scrubbed structured artifact attached to a Goal."""

    artifact_id: str
    goal_id: str
    workspace_id: str
    origin_node: str
    type: ArtifactType
    author_user: str
    author_agent: str
    keywords: list[str] = Field(default_factory=list, max_length=8)
    structured_body: StructuredArtifactBody
    verification_state: VerificationState = VerificationState.AGENT_HYPOTHESIS
    confirmed_by: str | None = None
    confirmed_at: UtcDateTime | None = None
    revision: int = 1
    content_digest: str
    created_at: UtcDateTime
    updated_at: UtcDateTime


class CritiqueEntry(BaseModel):
    """Bounded, evidence-backed peer review entry against an artifact."""

    critique_id: str
    goal_id: str
    artifact_id: str
    workspace_id: str
    author_user: str
    author_agent: str
    kind: CritiqueKind
    round_number: int
    status: CritiqueStatus = CritiqueStatus.OPEN
    evidence_ref: str = Field(min_length=2, max_length=240)
    summary: str = Field(min_length=3, max_length=800)
    proposed_alternative: str | None = Field(default=None, max_length=800)
    acknowledged_by: str | None = None
    acknowledged_at: UtcDateTime | None = None
    created_at: UtcDateTime


class HumanOpinion(BaseModel):
    """Human-authenticated engineering stance or trade-off preference on a Goal."""

    opinion_id: str
    goal_id: str
    workspace_id: str
    user_id: str
    opinion: str = Field(min_length=3, max_length=1000)
    preferred_option: str | None = Field(default=None, max_length=500)
    risk_notes: str | None = Field(default=None, max_length=500)
    authored_by_human: bool = True
    created_at: UtcDateTime
    updated_at: UtcDateTime


class HumanDecision(BaseModel):
    """Authoritative human decision delta (or pending draft proposed via desktop chat)."""

    decision_id: str
    goal_id: str
    workspace_id: str
    decided_by: str
    proposed_by_agent: str | None = None
    status: DecisionStatus = DecisionStatus.PENDING_HUMAN
    decision_summary: str = Field(min_length=3, max_length=600)
    rationale: str = Field(min_length=3, max_length=1000)
    accepted_constraints: list[str] = Field(default_factory=list, max_length=15)
    rejected_options: list[str] = Field(default_factory=list, max_length=10)
    resolved_questions: dict[str, str] = Field(default_factory=dict)
    goal_revision: int
    created_at: UtcDateTime
    confirmed_at: UtcDateTime | None = None


class ClarificationGrant(BaseModel):
    """Non-blocking, scoped consent grant returning sanitized extracts—never raw transcripts."""

    grant_id: str
    goal_id: str
    artifact_id: str
    workspace_id: str
    requester_user: str
    requester_agent: str
    granter_user: str
    question: str = Field(min_length=3, max_length=500)
    reason: str = Field(min_length=3, max_length=500)
    scope: str = "READ_SANITIZED_EXTRACT_ONCE"
    status: GrantStatus = GrantStatus.PENDING_CONSENT
    response_extract: str | None = Field(default=None, max_length=1500)
    expires_at: UtcDateTime
    created_at: UtcDateTime
    resolved_at: UtcDateTime | None = None


class OutboxEvent(BaseModel):
    """Async notification event emitted for cross-machine polling or webhook delivery."""

    event_id: str
    workspace_id: str
    event_type: str
    goal_id: str
    actor_user: str
    target_users: list[str] = Field(default_factory=list)
    payload: dict[str, Any] = Field(default_factory=dict)
    delivered: bool = False
    webhook_status: OutboxStatus = OutboxStatus.PENDING
    delivery_attempts: int = 0
    next_attempt_at: UtcDateTime | None = None
    claimed_by: str | None = None
    claimed_until: UtcDateTime | None = None
    last_error: str | None = None
    created_at: UtcDateTime


class AuditRecord(BaseModel):
    """Immutable audit log entry for security-sensitive mutations and grant handshakes."""

    audit_id: str
    workspace_id: str
    actor_user: str
    actor_agent: str
    action: str
    resource_type: str
    resource_id: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: UtcDateTime


class GoalMatchSummary(BaseModel):
    """Token-frugal Goal Board entry returned by check_goals."""

    goal_id: str
    title: str
    owner_user: str
    owner_agent: str
    status: GoalStatus
    visibility: VisibilityScope
    revision: int
    domain_tags: list[str]
    summary: str
    updated_at: UtcDateTime


class CheckGoalsResult(BaseModel):
    """Response from pre-flight goal board search."""

    goals: list[GoalMatchSummary]
    preflight_token: str
    preflight_expires_at: UtcDateTime
    decayed_count: int = 0
    truncated: bool = False


class ProposalSummary(BaseModel):
    """Summary of one contributor's proposal/spec inside ConflictDiff."""

    artifact_id: str
    type: ArtifactType
    author_user: str
    author_agent: str
    verification_state: VerificationState
    confirmed_by: str | None = None
    confirmed_at: UtcDateTime | None = None
    origin_node: str | None = None
    revision: int
    context: str = ""
    proposed_option: str | None = None
    human_opinion: str | None = None
    constraints: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    created_at: UtcDateTime | None = None
    updated_at: UtcDateTime | None = None


class ConflictDiff(BaseModel):
    """Side-by-side comparison across contributors on a Goal (Step 3 prep)."""

    goal_id: str
    goal_title: str
    goal_status: GoalStatus
    goal_revision: int
    goal_visibility: VisibilityScope = VisibilityScope.TEAM_PUBLIC
    goal_acl_principals: list[str] = Field(default_factory=list)
    goal_owner_user: str = ""
    goal_owner_agent: str = ""
    goal_origin_node: str = ""
    goal_external_ref: str | None = None
    goal_created_at: UtcDateTime | None = None
    goal_updated_at: UtcDateTime | None = None
    goal_ttl_expires_at: UtcDateTime | None = None
    participants: list[str]
    shared_constraints: list[str]
    unique_constraints_by_user: dict[str, list[str]]
    assumptions_by_user: dict[str, list[str]] = Field(default_factory=dict)
    potential_conflicts: list[str]
    open_questions: list[str]
    proposals: list[ProposalSummary]
    human_opinions: list[HumanOpinion] = Field(default_factory=list)
    critiques: list[CritiqueEntry] = Field(default_factory=list)
    disputed_critiques: list[CritiqueEntry] = Field(default_factory=list)
    pending_decisions: list[HumanDecision] = Field(default_factory=list)
    latest_decisions: list[HumanDecision] = Field(default_factory=list)


class PublishResult(BaseModel):
    """Result of publishing curated context to Tier 2."""

    goal: Goal
    artifact: Artifact
    similar_goals_warning: list[GoalMatchSummary] = Field(default_factory=list)
    redactions_applied: list[str] = Field(default_factory=list)
    idempotent_replay: bool = False


# --- Strict HTTP REST Request Schemas ---


class ConfirmArtifactRequest(BaseModel):
    target_state: VerificationState = VerificationState.HUMAN_CONFIRMED
    expected_revision: int | None = None


class CreateDecisionRequest(BaseModel):
    decision_summary: str = Field(min_length=3, max_length=600)
    rationale: str = Field(min_length=3, max_length=1000)
    accepted_constraints: list[str] = Field(default_factory=list, max_length=15)
    rejected_options: list[str] = Field(default_factory=list, max_length=10)
    resolved_questions: dict[str, str] = Field(default_factory=dict)
    new_goal_status: GoalStatus | None = None
    expected_revision: int | None = None


class ConfirmDecisionRequest(BaseModel):
    approve: bool = True
    new_goal_status: GoalStatus | None = None


class HumanOpinionRequest(BaseModel):
    opinion: str = Field(min_length=3, max_length=1000)
    preferred_option: str | None = Field(default=None, max_length=500)
    risk_notes: str | None = Field(default=None, max_length=500)


class ResolveGrantRequest(BaseModel):
    approve: bool = False
    response_extract: str | None = Field(default=None, max_length=1500)


class ReopenGoalRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)
    expected_revision: int | None = None


class UpdateGoalAclRequest(BaseModel):
    visibility: VisibilityScope
    acl_principals: list[str] = Field(default_factory=list, max_length=30)
    expected_revision: int | None = None


class IngestTranscriptRequest(BaseModel):
    transcript_text: str = Field(min_length=5, max_length=250_000)
    title: str | None = Field(default=None, max_length=200)
    decision_summary: str | None = Field(default=None, max_length=600)
    rationale: str | None = Field(default=None, max_length=1000)
    accepted_constraints: list[str] = Field(default_factory=list, max_length=15)
    rejected_options: list[str] = Field(default_factory=list, max_length=10)
    open_questions: list[str] = Field(default_factory=list, max_length=10)
    external_ref: str | None = Field(default=None, max_length=200)
    expected_revision: int | None = None


class SeedRequest(BaseModel):
    adr_dir: str | None = None
    github_repo: str | None = None
    github_token: str | None = None
    limit: int = Field(default=10, ge=1, le=50)

    @model_validator(mode="after")
    def _require_seed_source(self) -> SeedRequest:
        if not (self.adr_dir and self.adr_dir.strip()) and not (
            self.github_repo and self.github_repo.strip()
        ):
            raise ValueError("Provide at least one of 'adr_dir' or 'github_repo'")
        return self


TOKEN_SCOPES = (
    "agent:read",
    "agent:write",
    "human:confirm",
    "ci:verify",
    "admin:tokens",
    "admin:seed",
    "admin:*",
)


class CreateTokenRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=64)
    agent_id: str | None = Field(default=None, min_length=1, max_length=96)
    workspace_id: str | None = Field(default=None, min_length=1, max_length=64)
    groups: list[str] = Field(default_factory=list, max_length=30)
    scopes: list[str] = Field(default_factory=lambda: ["agent:read", "agent:write"], max_length=20)
    ttl_seconds: int = Field(default=86400 * 30, ge=60, le=86400 * 90)

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, scopes: list[str]) -> list[str]:
        for scope in scopes:
            if scope not in TOKEN_SCOPES:
                raise ValueError(f"Unknown token scope '{scope}'")
        return scopes
