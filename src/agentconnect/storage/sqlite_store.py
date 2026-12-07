"""SQLite + FTS5 persistent storage backend with WAL mode and optimistic locking."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from agentconnect.models import (
    Artifact,
    ArtifactType,
    AuditRecord,
    ClarificationGrant,
    CritiqueEntry,
    CritiqueKind,
    CritiqueStatus,
    Goal,
    GoalStatus,
    GrantStatus,
    HumanDecision,
    OutboxEvent,
    StructuredArtifactBody,
    VerificationState,
    VisibilityScope,
)
from agentconnect.storage.base import NotFoundError, RevisionConflictError


def _dt_to_iso(dt: datetime) -> str:
    return dt.isoformat()


def _iso_to_dt(raw: str) -> datetime:
    return datetime.fromisoformat(raw)


def _fts_query_from_text(query: str) -> str | None:
    tokens = re.findall(r"[A-Za-z0-9_]+", query)
    if not tokens:
        return None
    # Quote each token to eliminate FTS5 syntax errors on operators or punctuation.
    return " OR ".join(f'"{t}"' for t in tokens[:12])


class SQLiteStore:
    """Thread-safe SQLite backend using FTS5 BM25 indexing."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def init_schema(self) -> None:
        """Initialize tables and FTS5 virtual index if absent."""
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS goals (
                    goal_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    origin_node TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    owner_user TEXT NOT NULL,
                    owner_agent TEXT NOT NULL,
                    domain_tags_json TEXT NOT NULL,
                    visibility TEXT NOT NULL,
                    acl_principals_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    ttl_expires_at TEXT NOT NULL,
                    external_ref TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, goal_id)
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS goals_fts USING fts5(
                    goal_id UNINDEXED,
                    workspace_id UNINDEXED,
                    title,
                    summary,
                    tags_text,
                    tokenize='porter unicode61'
                );

                CREATE TABLE IF NOT EXISTS artifacts (
                    artifact_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    origin_node TEXT NOT NULL,
                    type TEXT NOT NULL,
                    author_user TEXT NOT NULL,
                    author_agent TEXT NOT NULL,
                    keywords_json TEXT NOT NULL,
                    structured_body_json TEXT NOT NULL,
                    verification_state TEXT NOT NULL,
                    confirmed_by TEXT,
                    confirmed_at TEXT,
                    revision INTEGER NOT NULL,
                    content_digest TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, artifact_id),
                    FOREIGN KEY (workspace_id, goal_id)
                        REFERENCES goals(workspace_id, goal_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS critiques (
                    critique_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    author_user TEXT NOT NULL,
                    author_agent TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    round_number INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    evidence_ref TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    proposed_alternative TEXT,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, critique_id)
                );

                CREATE TABLE IF NOT EXISTS human_decisions (
                    decision_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    decided_by TEXT NOT NULL,
                    decision_summary TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    accepted_constraints_json TEXT NOT NULL,
                    rejected_options_json TEXT NOT NULL,
                    resolved_questions_json TEXT NOT NULL,
                    goal_revision INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, decision_id)
                );

                CREATE TABLE IF NOT EXISTS clarification_grants (
                    grant_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    requester_user TEXT NOT NULL,
                    requester_agent TEXT NOT NULL,
                    granter_user TEXT NOT NULL,
                    question TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    status TEXT NOT NULL,
                    response_extract TEXT,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    PRIMARY KEY (workspace_id, grant_id)
                );

                CREATE TABLE IF NOT EXISTS outbox_events (
                    event_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    actor_user TEXT NOT NULL,
                    target_users_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0,
                    delivery_attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    audit_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    actor_user TEXT NOT NULL,
                    actor_agent TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _row_to_goal(self, row: sqlite3.Row) -> Goal:
        return Goal(
            goal_id=row["goal_id"],
            workspace_id=row["workspace_id"],
            origin_node=row["origin_node"],
            title=row["title"],
            summary=row["summary"],
            owner_user=row["owner_user"],
            owner_agent=row["owner_agent"],
            domain_tags=json.loads(row["domain_tags_json"]),
            visibility=VisibilityScope(row["visibility"]),
            acl_principals=json.loads(row["acl_principals_json"]),
            status=GoalStatus(row["status"]),
            revision=int(row["revision"]),
            ttl_expires_at=_iso_to_dt(row["ttl_expires_at"]),
            external_ref=row["external_ref"],
            created_at=_iso_to_dt(row["created_at"]),
            updated_at=_iso_to_dt(row["updated_at"]),
        )

    def _row_to_artifact(self, row: sqlite3.Row) -> Artifact:
        return Artifact(
            artifact_id=row["artifact_id"],
            goal_id=row["goal_id"],
            workspace_id=row["workspace_id"],
            origin_node=row["origin_node"],
            type=ArtifactType(row["type"]),
            author_user=row["author_user"],
            author_agent=row["author_agent"],
            keywords=json.loads(row["keywords_json"]),
            structured_body=StructuredArtifactBody.model_validate_json(row["structured_body_json"]),
            verification_state=VerificationState(row["verification_state"]),
            confirmed_by=row["confirmed_by"],
            confirmed_at=_iso_to_dt(row["confirmed_at"]) if row["confirmed_at"] else None,
            revision=int(row["revision"]),
            content_digest=row["content_digest"],
            created_at=_iso_to_dt(row["created_at"]),
            updated_at=_iso_to_dt(row["updated_at"]),
        )

    def _upsert_fts(self, goal: Goal) -> None:
        self._conn.execute(
            "DELETE FROM goals_fts WHERE workspace_id = ? AND goal_id = ?",
            (goal.workspace_id, goal.goal_id),
        )
        self._conn.execute(
            """
            INSERT INTO goals_fts (goal_id, workspace_id, title, summary, tags_text)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                goal.goal_id,
                goal.workspace_id,
                goal.title,
                goal.summary,
                " ".join(goal.domain_tags),
            ),
        )

    def decay_stale_goals(self, workspace_id: str, now: datetime) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE goals
                SET status = ?, revision = revision + 1, updated_at = ?
                WHERE workspace_id = ? AND status = ? AND ttl_expires_at <= ?
                """,
                (
                    GoalStatus.STALE.value,
                    _dt_to_iso(now),
                    workspace_id,
                    GoalStatus.ACTIVE.value,
                    _dt_to_iso(now),
                ),
            )
            return int(cur.rowcount)

    def search_goals(
        self,
        workspace_id: str,
        query: str | None,
        tags: list[str] | None,
        include_stale: bool,
        limit: int,
    ) -> list[Goal]:
        allowed_statuses = [GoalStatus.ACTIVE.value, GoalStatus.CONVERGED.value]
        if include_stale:
            allowed_statuses.append(GoalStatus.STALE.value)
        status_placeholders = ",".join("?" for _ in allowed_statuses)

        combined_query = " ".join(
            p for p in [query or "", " ".join(tags or [])] if p.strip()
        ).strip()
        fts_expr = _fts_query_from_text(combined_query) if combined_query else None

        with self._lock:
            if fts_expr:
                rows = self._conn.execute(
                    f"""
                    SELECT g.*
                    FROM goals_fts f
                    JOIN goals g
                      ON g.goal_id = f.goal_id AND g.workspace_id = f.workspace_id
                    WHERE f.goals_fts MATCH ?
                      AND g.workspace_id = ?
                      AND g.status IN ({status_placeholders})
                    ORDER BY bm25(goals_fts), g.updated_at DESC
                    LIMIT ?
                    """,
                    (fts_expr, workspace_id, *allowed_statuses, limit * 3),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"""
                    SELECT *
                    FROM goals
                    WHERE workspace_id = ?
                      AND status IN ({status_placeholders})
                    ORDER BY updated_at DESC
                    LIMIT ?
                    """,
                    (workspace_id, *allowed_statuses, limit * 3),
                ).fetchall()

        goals = [self._row_to_goal(r) for r in rows]
        if tags:
            want = {t.lower().strip() for t in tags if t.strip()}
            # Prefer exact tag overlaps first while keeping FTS matches.
            goals.sort(
                key=lambda g: (
                    -len(want & {dt.lower() for dt in g.domain_tags}),
                    -g.updated_at.timestamp(),
                )
            )
        return goals[:limit]

    def list_active_goals(self, workspace_id: str) -> list[Goal]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM goals
                WHERE workspace_id = ? AND status IN (?, ?, ?)
                ORDER BY updated_at DESC
                """,
                (
                    workspace_id,
                    GoalStatus.ACTIVE.value,
                    GoalStatus.STALE.value,
                    GoalStatus.CONVERGED.value,
                ),
            ).fetchall()
        return [self._row_to_goal(r) for r in rows]

    def get_goal(self, workspace_id: str, goal_id: str) -> Goal | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
        return self._row_to_goal(row) if row else None

    def create_goal_and_artifact(self, goal: Goal, artifact: Artifact) -> tuple[Goal, Artifact]:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO goals (
                    goal_id, workspace_id, origin_node, title, summary,
                    owner_user, owner_agent, domain_tags_json, visibility,
                    acl_principals_json, status, revision, ttl_expires_at,
                    external_ref, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    goal.goal_id,
                    goal.workspace_id,
                    goal.origin_node,
                    goal.title,
                    goal.summary,
                    goal.owner_user,
                    goal.owner_agent,
                    json.dumps(goal.domain_tags),
                    goal.visibility.value,
                    json.dumps(goal.acl_principals),
                    goal.status.value,
                    goal.revision,
                    _dt_to_iso(goal.ttl_expires_at),
                    goal.external_ref,
                    _dt_to_iso(goal.created_at),
                    _dt_to_iso(goal.updated_at),
                ),
            )
            self._upsert_fts(goal)
            self._insert_artifact(artifact)
        return goal, artifact

    def _insert_artifact(self, artifact: Artifact) -> None:
        self._conn.execute(
            """
            INSERT INTO artifacts (
                artifact_id, goal_id, workspace_id, origin_node, type,
                author_user, author_agent, keywords_json, structured_body_json,
                verification_state, confirmed_by, confirmed_at, revision,
                content_digest, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                artifact.artifact_id,
                artifact.goal_id,
                artifact.workspace_id,
                artifact.origin_node,
                artifact.type.value,
                artifact.author_user,
                artifact.author_agent,
                json.dumps(artifact.keywords),
                artifact.structured_body.model_dump_json(),
                artifact.verification_state.value,
                artifact.confirmed_by,
                _dt_to_iso(artifact.confirmed_at) if artifact.confirmed_at else None,
                artifact.revision,
                artifact.content_digest,
                _dt_to_iso(artifact.created_at),
                _dt_to_iso(artifact.updated_at),
            ),
        )

    def update_goal_and_add_artifact(
        self,
        workspace_id: str,
        goal_id: str,
        expected_revision: int,
        summary: str | None,
        domain_tags: list[str] | None,
        ttl_expires_at: datetime,
        artifact: Artifact,
    ) -> tuple[Goal, Artifact]:
        with self._lock, self._conn:
            existing_row = self._conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            if not existing_row:
                raise NotFoundError(f"Goal '{goal_id}' not found")
            existing = self._row_to_goal(existing_row)
            if existing.revision != expected_revision:
                raise RevisionConflictError(
                    resource_id=goal_id,
                    expected_revision=expected_revision,
                    current_revision=existing.revision,
                    current_snapshot={
                        "title": existing.title,
                        "summary": existing.summary,
                        "status": existing.status.value,
                        "updated_at": existing.updated_at.isoformat(),
                    },
                )

            new_summary = summary if summary else existing.summary
            new_tags = (
                sorted(set(existing.domain_tags + domain_tags))[:6]
                if domain_tags
                else existing.domain_tags
            )
            now_iso = _dt_to_iso(artifact.updated_at)
            new_status = (
                GoalStatus.ACTIVE.value
                if existing.status == GoalStatus.STALE
                else existing.status.value
            )
            cur = self._conn.execute(
                """
                UPDATE goals
                SET summary = ?, domain_tags_json = ?, ttl_expires_at = ?,
                    status = ?, revision = revision + 1, updated_at = ?
                WHERE workspace_id = ? AND goal_id = ? AND revision = ?
                """,
                (
                    new_summary,
                    json.dumps(new_tags),
                    _dt_to_iso(ttl_expires_at),
                    new_status,
                    now_iso,
                    workspace_id,
                    goal_id,
                    expected_revision,
                ),
            )
            if cur.rowcount != 1:
                raise RevisionConflictError(
                    resource_id=goal_id,
                    expected_revision=expected_revision,
                    current_revision=existing.revision,
                )

            self._insert_artifact(artifact)
            updated_row = self._conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            assert updated_row is not None
            updated_goal = self._row_to_goal(updated_row)
            self._upsert_fts(updated_goal)
        return updated_goal, artifact

    def list_artifacts(self, workspace_id: str, goal_id: str) -> list[Artifact]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM artifacts
                WHERE workspace_id = ? AND goal_id = ?
                ORDER BY created_at ASC
                """,
                (workspace_id, goal_id),
            ).fetchall()
        return [self._row_to_artifact(r) for r in rows]

    def get_artifact(self, workspace_id: str, artifact_id: str) -> Artifact | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                (workspace_id, artifact_id),
            ).fetchone()
        return self._row_to_artifact(row) if row else None

    def confirm_artifact(
        self,
        workspace_id: str,
        artifact_id: str,
        target_state: VerificationState,
        confirmed_by: str,
        confirmed_at: datetime,
        expected_revision: int | None = None,
    ) -> Artifact:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                (workspace_id, artifact_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Artifact '{artifact_id}' not found")
            art = self._row_to_artifact(row)
            if expected_revision is not None and art.revision != expected_revision:
                raise RevisionConflictError(
                    resource_id=artifact_id,
                    expected_revision=expected_revision,
                    current_revision=art.revision,
                )
            now_iso = _dt_to_iso(confirmed_at)
            self._conn.execute(
                """
                UPDATE artifacts
                SET verification_state = ?, confirmed_by = ?, confirmed_at = ?,
                    revision = revision + 1, updated_at = ?
                WHERE workspace_id = ? AND artifact_id = ?
                """,
                (
                    target_state.value,
                    confirmed_by,
                    now_iso,
                    now_iso,
                    workspace_id,
                    artifact_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                (workspace_id, artifact_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_artifact(updated)

    def add_critique(self, critique: CritiqueEntry, max_rounds: int) -> tuple[CritiqueEntry, bool]:
        escalated = False
        with self._lock, self._conn:
            count_row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM critiques
                WHERE workspace_id = ? AND artifact_id = ?
                """,
                (critique.workspace_id, critique.artifact_id),
            ).fetchone()
            round_num = int(count_row["cnt"]) + 1 if count_row else 1
            status = critique.status
            if round_num > max_rounds:
                status = CritiqueStatus.DISPUTED_NEEDS_HUMAN
                escalated = True

            stored = critique.model_copy(update={"round_number": round_num, "status": status})
            self._conn.execute(
                """
                INSERT INTO critiques (
                    critique_id, goal_id, artifact_id, workspace_id, author_user,
                    author_agent, kind, round_number, status, evidence_ref,
                    summary, proposed_alternative, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stored.critique_id,
                    stored.goal_id,
                    stored.artifact_id,
                    stored.workspace_id,
                    stored.author_user,
                    stored.author_agent,
                    stored.kind.value,
                    stored.round_number,
                    stored.status.value,
                    stored.evidence_ref,
                    stored.summary,
                    stored.proposed_alternative,
                    _dt_to_iso(stored.created_at),
                ),
            )
        return stored, escalated

    def list_critiques(self, workspace_id: str, goal_id: str) -> list[CritiqueEntry]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM critiques
                WHERE workspace_id = ? AND goal_id = ?
                ORDER BY created_at ASC
                """,
                (workspace_id, goal_id),
            ).fetchall()
        return [
            CritiqueEntry(
                critique_id=r["critique_id"],
                goal_id=r["goal_id"],
                artifact_id=r["artifact_id"],
                workspace_id=r["workspace_id"],
                author_user=r["author_user"],
                author_agent=r["author_agent"],
                kind=CritiqueKind(r["kind"]),
                round_number=int(r["round_number"]),
                status=CritiqueStatus(r["status"]),
                evidence_ref=r["evidence_ref"],
                summary=r["summary"],
                proposed_alternative=r["proposed_alternative"],
                created_at=_iso_to_dt(r["created_at"]),
            )
            for r in rows
        ]

    def record_human_decision(
        self,
        decision: HumanDecision,
        new_goal_status: GoalStatus | None = None,
    ) -> HumanDecision:
        with self._lock, self._conn:
            goal_row = self._conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (decision.workspace_id, decision.goal_id),
            ).fetchone()
            if not goal_row:
                raise NotFoundError(f"Goal '{decision.goal_id}' not found")
            current_rev = int(goal_row["revision"])
            next_rev = current_rev + 1
            status_val = new_goal_status.value if new_goal_status else goal_row["status"]

            self._conn.execute(
                """
                UPDATE goals
                SET revision = ?, status = ?, updated_at = ?
                WHERE workspace_id = ? AND goal_id = ?
                """,
                (
                    next_rev,
                    status_val,
                    _dt_to_iso(decision.created_at),
                    decision.workspace_id,
                    decision.goal_id,
                ),
            )
            stored = decision.model_copy(update={"goal_revision": next_rev})
            self._conn.execute(
                """
                INSERT INTO human_decisions (
                    decision_id, goal_id, workspace_id, decided_by, decision_summary,
                    rationale, accepted_constraints_json, rejected_options_json,
                    resolved_questions_json, goal_revision, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stored.decision_id,
                    stored.goal_id,
                    stored.workspace_id,
                    stored.decided_by,
                    stored.decision_summary,
                    stored.rationale,
                    json.dumps(stored.accepted_constraints),
                    json.dumps(stored.rejected_options),
                    json.dumps(stored.resolved_questions),
                    stored.goal_revision,
                    _dt_to_iso(stored.created_at),
                ),
            )
            return stored

    def list_decisions(
        self, workspace_id: str, goal_id: str, since_revision: int = 0
    ) -> list[HumanDecision]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM human_decisions
                WHERE workspace_id = ? AND goal_id = ? AND goal_revision > ?
                ORDER BY goal_revision ASC
                """,
                (workspace_id, goal_id, since_revision),
            ).fetchall()
        return [
            HumanDecision(
                decision_id=r["decision_id"],
                goal_id=r["goal_id"],
                workspace_id=r["workspace_id"],
                decided_by=r["decided_by"],
                decision_summary=r["decision_summary"],
                rationale=r["rationale"],
                accepted_constraints=json.loads(r["accepted_constraints_json"]),
                rejected_options=json.loads(r["rejected_options_json"]),
                resolved_questions=json.loads(r["resolved_questions_json"]),
                goal_revision=int(r["goal_revision"]),
                created_at=_iso_to_dt(r["created_at"]),
            )
            for r in rows
        ]

    def _row_to_grant(self, r: sqlite3.Row) -> ClarificationGrant:
        return ClarificationGrant(
            grant_id=r["grant_id"],
            goal_id=r["goal_id"],
            artifact_id=r["artifact_id"],
            workspace_id=r["workspace_id"],
            requester_user=r["requester_user"],
            requester_agent=r["requester_agent"],
            granter_user=r["granter_user"],
            question=r["question"],
            reason=r["reason"],
            scope=r["scope"],
            status=GrantStatus(r["status"]),
            response_extract=r["response_extract"],
            expires_at=_iso_to_dt(r["expires_at"]),
            created_at=_iso_to_dt(r["created_at"]),
            resolved_at=_iso_to_dt(r["resolved_at"]) if r["resolved_at"] else None,
        )

    def create_grant(self, grant: ClarificationGrant) -> ClarificationGrant:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO clarification_grants (
                    grant_id, goal_id, artifact_id, workspace_id, requester_user,
                    requester_agent, granter_user, question, reason, scope,
                    status, response_extract, expires_at, created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    grant.grant_id,
                    grant.goal_id,
                    grant.artifact_id,
                    grant.workspace_id,
                    grant.requester_user,
                    grant.requester_agent,
                    grant.granter_user,
                    grant.question,
                    grant.reason,
                    grant.scope,
                    grant.status.value,
                    grant.response_extract,
                    _dt_to_iso(grant.expires_at),
                    _dt_to_iso(grant.created_at),
                    _dt_to_iso(grant.resolved_at) if grant.resolved_at else None,
                ),
            )
        return grant

    def get_grant(self, workspace_id: str, grant_id: str) -> ClarificationGrant | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM clarification_grants WHERE workspace_id = ? AND grant_id = ?",
                (workspace_id, grant_id),
            ).fetchone()
        return self._row_to_grant(row) if row else None

    def find_latest_grant(
        self, workspace_id: str, artifact_id: str, requester_user: str
    ) -> ClarificationGrant | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM clarification_grants
                WHERE workspace_id = ? AND artifact_id = ? AND requester_user = ?
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (workspace_id, artifact_id, requester_user),
            ).fetchone()
        return self._row_to_grant(row) if row else None

    def resolve_grant(
        self,
        workspace_id: str,
        grant_id: str,
        status: GrantStatus,
        response_extract: str | None,
        resolved_at: datetime,
    ) -> ClarificationGrant:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE clarification_grants
                SET status = ?, response_extract = ?, resolved_at = ?
                WHERE workspace_id = ? AND grant_id = ?
                """,
                (
                    status.value,
                    response_extract,
                    _dt_to_iso(resolved_at),
                    workspace_id,
                    grant_id,
                ),
            )
            if cur.rowcount != 1:
                raise NotFoundError(f"Grant '{grant_id}' not found")
            row = self._conn.execute(
                "SELECT * FROM clarification_grants WHERE workspace_id = ? AND grant_id = ?",
                (workspace_id, grant_id),
            ).fetchone()
            assert row is not None
            return self._row_to_grant(row)

    def consume_grant(self, workspace_id: str, grant_id: str) -> ClarificationGrant:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE clarification_grants
                SET status = ?
                WHERE workspace_id = ? AND grant_id = ? AND status = ?
                """,
                (
                    GrantStatus.CONSUMED.value,
                    workspace_id,
                    grant_id,
                    GrantStatus.APPROVED.value,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM clarification_grants WHERE workspace_id = ? AND grant_id = ?",
                (workspace_id, grant_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Grant '{grant_id}' not found")
            return self._row_to_grant(row)

    def append_event(self, event: OutboxEvent) -> OutboxEvent:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO outbox_events (
                    event_id, workspace_id, event_type, goal_id, actor_user,
                    target_users_json, payload_json, delivered, delivery_attempts,
                    last_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.workspace_id,
                    event.event_type,
                    event.goal_id,
                    event.actor_user,
                    json.dumps(event.target_users),
                    json.dumps(event.payload, default=str),
                    1 if event.delivered else 0,
                    event.delivery_attempts,
                    event.last_error,
                    _dt_to_iso(event.created_at),
                ),
            )
        return event

    def list_events(
        self,
        workspace_id: str,
        target_user: str | None = None,
        undelivered_only: bool = False,
        limit: int = 50,
    ) -> list[OutboxEvent]:
        clauses = ["workspace_id = ?"]
        params: list[object] = [workspace_id]
        if undelivered_only:
            clauses.append("delivered = 0")
        sql = (
            "SELECT * FROM outbox_events WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at DESC LIMIT ?"
        )
        params.append(limit * 3 if target_user else limit)

        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()

        events: list[OutboxEvent] = []
        for r in rows:
            targets = json.loads(r["target_users_json"])
            if target_user and targets and target_user not in targets and "*" not in targets:
                continue
            events.append(
                OutboxEvent(
                    event_id=r["event_id"],
                    workspace_id=r["workspace_id"],
                    event_type=r["event_type"],
                    goal_id=r["goal_id"],
                    actor_user=r["actor_user"],
                    target_users=targets,
                    payload=json.loads(r["payload_json"]),
                    delivered=bool(r["delivered"]),
                    delivery_attempts=int(r["delivery_attempts"]),
                    last_error=r["last_error"],
                    created_at=_iso_to_dt(r["created_at"]),
                )
            )
            if len(events) >= limit:
                break
        return events

    def mark_event_delivered(
        self, event_id: str, delivered: bool, error: str | None = None
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE outbox_events
                SET delivered = ?, delivery_attempts = delivery_attempts + 1, last_error = ?
                WHERE event_id = ?
                """,
                (1 if delivered else 0, error, event_id),
            )

    def append_audit(self, record: AuditRecord) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_logs (
                    audit_id, workspace_id, actor_user, actor_agent,
                    action, resource_type, resource_id, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.audit_id,
                    record.workspace_id,
                    record.actor_user,
                    record.actor_agent,
                    record.action,
                    record.resource_type,
                    record.resource_id,
                    json.dumps(record.details, default=str),
                    _dt_to_iso(record.created_at),
                ),
            )

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM audit_logs
                WHERE workspace_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (workspace_id, limit),
            ).fetchall()
        return [
            AuditRecord(
                audit_id=r["audit_id"],
                workspace_id=r["workspace_id"],
                actor_user=r["actor_user"],
                actor_agent=r["actor_agent"],
                action=r["action"],
                resource_type=r["resource_type"],
                resource_id=r["resource_id"],
                details=json.loads(r["details_json"]),
                created_at=_iso_to_dt(r["created_at"]),
            )
            for r in rows
        ]
