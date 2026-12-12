"""SQLite + external-content FTS5 persistent storage backend with WAL and OCC."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from agentconnect.models import (
    Artifact,
    ArtifactType,
    AuditRecord,
    ClarificationGrant,
    CritiqueEntry,
    CritiqueKind,
    CritiqueStatus,
    DecisionStatus,
    Goal,
    GoalStatus,
    GrantStatus,
    HumanDecision,
    HumanOpinion,
    OutboxEvent,
    OutboxStatus,
    StructuredArtifactBody,
    VerificationState,
    VisibilityScope,
    ensure_utc,
    utc_now,
)
from agentconnect.storage.base import (
    AuthorizationError,
    IdempotencyConflictError,
    NotFoundError,
    RevisionConflictError,
)


def _dt_to_iso(dt: datetime) -> str:
    return ensure_utc(dt).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _iso_to_dt(raw: str) -> datetime:
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return ensure_utc(datetime.fromisoformat(raw))


def _fts_query_from_text(query: str) -> str | None:
    tokens = re.findall(r"[A-Za-z0-9_]+", query)
    if not tokens:
        return None
    return " OR ".join(f'"{t}"' for t in tokens[:16])


class SQLiteStore:
    """Thread-safe SQLite backend using WAL mode, BEGIN IMMEDIATE, and FTS5 triggers."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                yield self._conn
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
            else:
                self._conn.execute("COMMIT;")

    def ping(self) -> None:
        """Execute lightweight health probe query."""
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()

    def close(self) -> None:
        """Checkpoint WAL and close the underlying SQLite connection."""
        with self._lock:
            try:
                if self.db_path != ":memory:":
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            self._conn.close()

    def init_schema(self) -> None:
        """Initialize tables, indexes, triggers, and external-content FTS5 index."""
        # executescript commits implicitly before executing, so guard with _lock directly.
        with self._lock:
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

                CREATE INDEX IF NOT EXISTS idx_goals_ws_status_updated
                    ON goals (workspace_id, status, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_goals_ws_status_ttl
                    ON goals (workspace_id, status, ttl_expires_at);
                CREATE INDEX IF NOT EXISTS idx_goals_ws_extref
                    ON goals (workspace_id, external_ref);

                CREATE VIRTUAL TABLE IF NOT EXISTS goals_fts USING fts5(
                    title,
                    summary,
                    domain_tags_json,
                    content='goals',
                    content_rowid='rowid',
                    tokenize='porter unicode61'
                );

                CREATE TRIGGER IF NOT EXISTS goals_ai AFTER INSERT ON goals BEGIN
                    INSERT INTO goals_fts(rowid, title, summary, domain_tags_json)
                    VALUES (new.rowid, new.title, new.summary, new.domain_tags_json);
                END;

                CREATE TRIGGER IF NOT EXISTS goals_ad AFTER DELETE ON goals BEGIN
                    INSERT INTO goals_fts(goals_fts, rowid, title, summary, domain_tags_json)
                    VALUES ('delete', old.rowid, old.title, old.summary, old.domain_tags_json);
                END;

                CREATE TRIGGER IF NOT EXISTS goals_au AFTER UPDATE ON goals BEGIN
                    INSERT INTO goals_fts(goals_fts, rowid, title, summary, domain_tags_json)
                    VALUES ('delete', old.rowid, old.title, old.summary, old.domain_tags_json);
                    INSERT INTO goals_fts(rowid, title, summary, domain_tags_json)
                    VALUES (new.rowid, new.title, new.summary, new.domain_tags_json);
                END;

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

                CREATE INDEX IF NOT EXISTS idx_artifacts_goal_created
                    ON artifacts (workspace_id, goal_id, created_at ASC);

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
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, critique_id),
                    UNIQUE (workspace_id, artifact_id, round_number),
                    FOREIGN KEY (workspace_id, goal_id)
                        REFERENCES goals(workspace_id, goal_id) ON DELETE CASCADE,
                    FOREIGN KEY (workspace_id, artifact_id)
                        REFERENCES artifacts(workspace_id, artifact_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_critiques_goal_created
                    ON critiques (workspace_id, goal_id, created_at ASC);

                CREATE TABLE IF NOT EXISTS human_opinions (
                    opinion_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    opinion TEXT NOT NULL,
                    preferred_option TEXT,
                    risk_notes TEXT,
                    authored_by_human INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, opinion_id),
                    UNIQUE (workspace_id, goal_id, user_id),
                    FOREIGN KEY (workspace_id, goal_id)
                        REFERENCES goals(workspace_id, goal_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS human_decisions (
                    decision_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    decided_by TEXT NOT NULL,
                    proposed_by_agent TEXT,
                    status TEXT NOT NULL DEFAULT 'PENDING_HUMAN',
                    decision_summary TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    accepted_constraints_json TEXT NOT NULL,
                    rejected_options_json TEXT NOT NULL,
                    resolved_questions_json TEXT NOT NULL,
                    goal_revision INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    confirmed_at TEXT,
                    PRIMARY KEY (workspace_id, decision_id),
                    FOREIGN KEY (workspace_id, goal_id)
                        REFERENCES goals(workspace_id, goal_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_decisions_goal_rev
                    ON human_decisions (workspace_id, goal_id, goal_revision ASC);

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
                    PRIMARY KEY (workspace_id, grant_id),
                    FOREIGN KEY (workspace_id, goal_id)
                        REFERENCES goals(workspace_id, goal_id) ON DELETE CASCADE,
                    FOREIGN KEY (workspace_id, artifact_id)
                        REFERENCES artifacts(workspace_id, artifact_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_grants_lookup
                    ON clarification_grants (
                        workspace_id, artifact_id, requester_user, created_at DESC
                    );

                CREATE TABLE IF NOT EXISTS event_cursors (
                    workspace_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    last_event_id TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, user_id)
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
                    webhook_status TEXT NOT NULL DEFAULT 'PENDING',
                    delivery_attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TEXT,
                    claimed_by TEXT,
                    claimed_until TEXT,
                    last_error TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_outbox_ws_status_next
                    ON outbox_events (
                        workspace_id, webhook_status, next_attempt_at, created_at ASC
                    );
                CREATE INDEX IF NOT EXISTS idx_outbox_ws_created
                    ON outbox_events (workspace_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_outbox_ws
                    ON outbox_events (workspace_id);

                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    event_id TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    delivered_at TEXT NOT NULL,
                    PRIMARY KEY (event_id, target_url)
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

                CREATE INDEX IF NOT EXISTS idx_audit_ws_created
                    ON audit_logs (workspace_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    workspace_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, operation, idempotency_key)
                );

                CREATE TABLE IF NOT EXISTS replay_nonces (
                    namespace TEXT NOT NULL,
                    nonce_key TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (namespace, nonce_key)
                );

                CREATE TABLE IF NOT EXISTS oauth_records (
                    namespace TEXT NOT NULL,
                    record_key TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    expires_at TEXT NULL,
                    PRIMARY KEY (namespace, record_key)
                );
                CREATE INDEX IF NOT EXISTS idx_oauth_records_exp ON oauth_records(expires_at);

                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (2, datetime('now'));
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

    def _row_to_critique(self, r: sqlite3.Row) -> CritiqueEntry:
        return CritiqueEntry(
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
            acknowledged_by=r["acknowledged_by"],
            acknowledged_at=(_iso_to_dt(r["acknowledged_at"]) if r["acknowledged_at"] else None),
            created_at=_iso_to_dt(r["created_at"]),
        )

    def _row_to_opinion(self, r: sqlite3.Row) -> HumanOpinion:
        return HumanOpinion(
            opinion_id=r["opinion_id"],
            goal_id=r["goal_id"],
            workspace_id=r["workspace_id"],
            user_id=r["user_id"],
            opinion=r["opinion"],
            preferred_option=r["preferred_option"],
            risk_notes=r["risk_notes"],
            authored_by_human=bool(r["authored_by_human"]),
            created_at=_iso_to_dt(r["created_at"]),
            updated_at=_iso_to_dt(r["updated_at"]),
        )

    def _row_to_decision(self, r: sqlite3.Row) -> HumanDecision:
        return HumanDecision(
            decision_id=r["decision_id"],
            goal_id=r["goal_id"],
            workspace_id=r["workspace_id"],
            decided_by=r["decided_by"],
            proposed_by_agent=r["proposed_by_agent"],
            status=DecisionStatus(r["status"]),
            decision_summary=r["decision_summary"],
            rationale=r["rationale"],
            accepted_constraints=json.loads(r["accepted_constraints_json"]),
            rejected_options=json.loads(r["rejected_options_json"]),
            resolved_questions=json.loads(r["resolved_questions_json"]),
            goal_revision=int(r["goal_revision"]),
            created_at=_iso_to_dt(r["created_at"]),
            confirmed_at=_iso_to_dt(r["confirmed_at"]) if r["confirmed_at"] else None,
        )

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

    def _row_to_event(self, r: sqlite3.Row) -> OutboxEvent:
        return OutboxEvent(
            event_id=r["event_id"],
            workspace_id=r["workspace_id"],
            event_type=r["event_type"],
            goal_id=r["goal_id"],
            actor_user=r["actor_user"],
            target_users=json.loads(r["target_users_json"]),
            payload=json.loads(r["payload_json"]),
            delivered=bool(r["seen"]) if "seen" in r.keys() else False,
            webhook_status=OutboxStatus(r["webhook_status"]),
            delivery_attempts=int(r["delivery_attempts"]),
            next_attempt_at=_iso_to_dt(r["next_attempt_at"]) if r["next_attempt_at"] else None,
            claimed_by=r["claimed_by"],
            claimed_until=_iso_to_dt(r["claimed_until"]) if r["claimed_until"] else None,
            last_error=r["last_error"],
            created_at=_iso_to_dt(r["created_at"]),
        )

    def _insert_event_in_tx(self, conn: sqlite3.Connection, event: OutboxEvent) -> None:
        conn.execute(
            """
            INSERT INTO outbox_events (
                event_id, workspace_id, event_type, goal_id, actor_user,
                target_users_json, payload_json, delivered, webhook_status,
                delivery_attempts, next_attempt_at, claimed_by, claimed_until,
                last_error, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                event.webhook_status.value,
                event.delivery_attempts,
                _dt_to_iso(event.next_attempt_at) if event.next_attempt_at else None,
                event.claimed_by,
                _dt_to_iso(event.claimed_until) if event.claimed_until else None,
                event.last_error,
                _dt_to_iso(event.created_at),
            ),
        )

    def _insert_audit_in_tx(self, conn: sqlite3.Connection, record: AuditRecord) -> None:
        conn.execute(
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

    def _check_and_save_idempotency(
        self,
        conn: sqlite3.Connection,
        *,
        workspace_id: str,
        operation: str,
        idempotency_key: str | None,
        request_hash: str | None,
    ) -> dict[str, str] | None:
        if not idempotency_key:
            return None
        row = conn.execute(
            """
            SELECT request_hash, response_json FROM idempotency_keys
            WHERE workspace_id = ? AND operation = ? AND idempotency_key = ?
            """,
            (workspace_id, operation, idempotency_key),
        ).fetchone()
        if not row:
            return None
        if request_hash and row["request_hash"] != request_hash:
            raise IdempotencyConflictError(
                f"Idempotency key '{idempotency_key}' already used with a different payload"
            )
        loaded: dict[str, str] = json.loads(row["response_json"])
        return loaded

    def _store_idempotency(
        self,
        conn: sqlite3.Connection,
        *,
        workspace_id: str,
        operation: str,
        idempotency_key: str | None,
        request_hash: str | None,
        response_payload: dict[str, str],
        created_at: datetime,
    ) -> None:
        if not idempotency_key:
            return
        conn.execute(
            """
            INSERT INTO idempotency_keys (
                workspace_id, operation, idempotency_key, request_hash, response_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                workspace_id,
                operation,
                idempotency_key,
                request_hash or "",
                json.dumps(response_payload),
                _dt_to_iso(created_at),
            ),
        )

    def _visibility_sql(
        self, viewer_user: str | None, viewer_groups: list[str] | None, alias: str = "g"
    ) -> tuple[str, list[object]]:
        if not viewer_user:
            return "1=1", []
        principals = [viewer_user, f"user:{viewer_user}"]
        for g in viewer_groups or []:
            principals.extend([g, f"group:{g}"])
        unique_principals = list(dict.fromkeys(principals))
        placeholders = ",".join("?" for _ in unique_principals)
        clause = (
            f"({alias}.visibility = 'TEAM_PUBLIC' OR {alias}.owner_user = ? OR "
            f"({alias}.visibility = 'PROJECT_ACL' AND EXISTS ("
            f"SELECT 1 FROM json_each({alias}.acl_principals_json) je "
            f"WHERE je.value IN ({placeholders}))))"
        )
        return clause, [viewer_user, *unique_principals]

    def decay_stale_goals(self, workspace_id: str, now: datetime, limit: int = 200) -> int:
        now_iso = _dt_to_iso(now)
        with self._write_tx() as conn:
            # Decay TTL status WITHOUT bumping content optimistic revision.
            cur = conn.execute(
                """
                UPDATE goals
                SET status = ?
                WHERE rowid IN (
                    SELECT rowid FROM goals
                    WHERE workspace_id = ? AND status = ? AND ttl_expires_at <= ?
                    LIMIT ?
                )
                """,
                (
                    GoalStatus.STALE.value,
                    workspace_id,
                    GoalStatus.ACTIVE.value,
                    now_iso,
                    limit,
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
        *,
        statuses: list[GoalStatus] | None = None,
        viewer_user: str | None = None,
        viewer_groups: list[str] | None = None,
    ) -> list[Goal]:
        if statuses is None:
            statuses = [GoalStatus.ACTIVE, GoalStatus.CONVERGED]
            if include_stale:
                statuses.append(GoalStatus.STALE)
        status_placeholders = ",".join("?" for _ in statuses)
        vis_sql, vis_params = self._visibility_sql(viewer_user, viewer_groups, alias="g")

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
                    JOIN goals g ON g.rowid = f.rowid
                    WHERE f.goals_fts MATCH ?
                      AND g.workspace_id = ?
                      AND g.status IN ({status_placeholders})
                      AND {vis_sql}
                    ORDER BY bm25(goals_fts), g.updated_at DESC
                    LIMIT ?
                    """,
                    (fts_expr, workspace_id, *statuses, *vis_params, limit * 2),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"""
                    SELECT g.*
                    FROM goals g
                    WHERE g.workspace_id = ?
                      AND g.status IN ({status_placeholders})
                      AND {vis_sql}
                    ORDER BY g.updated_at DESC
                    LIMIT ?
                    """,
                    (workspace_id, *statuses, *vis_params, limit * 2),
                ).fetchall()

        goals = [self._row_to_goal(r) for r in rows]
        if tags:
            want = {t.lower().strip() for t in tags if t.strip()}
            goals.sort(
                key=lambda g: (
                    -len(want & {dt.lower() for dt in g.domain_tags}),
                    -g.updated_at.timestamp(),
                )
            )
        return goals[:limit]

    def list_active_goals(self, workspace_id: str, limit: int = 100) -> list[Goal]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM goals
                WHERE workspace_id = ? AND status IN (?, ?, ?)
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (
                    workspace_id,
                    GoalStatus.ACTIVE.value,
                    GoalStatus.STALE.value,
                    GoalStatus.CONVERGED.value,
                    limit,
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

    def get_goals_by_ids(self, workspace_id: str, goal_ids: list[str]) -> dict[str, Goal]:
        if not goal_ids:
            return {}
        unique_ids = list(dict.fromkeys(goal_ids))
        placeholders = ",".join("?" for _ in unique_ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM goals WHERE workspace_id = ? AND goal_id IN ({placeholders})",
                (workspace_id, *unique_ids),
            ).fetchall()
        return {r["goal_id"]: self._row_to_goal(r) for r in rows}

    def get_goal_by_external_ref(self, workspace_id: str, external_ref: str) -> Goal | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND external_ref = ? LIMIT 1",
                (workspace_id, external_ref),
            ).fetchone()
        return self._row_to_goal(row) if row else None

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
    ) -> Goal:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Goal '{goal_id}' not found")
            existing = self._row_to_goal(row)
            if expected_revision is not None and existing.revision != expected_revision:
                raise RevisionConflictError(
                    goal_id,
                    expected_revision,
                    existing.revision,
                    {"status": existing.status.value, "title": existing.title},
                )
            if existing.status not in (GoalStatus.CONVERGED, GoalStatus.CLOSED, GoalStatus.STALE):
                raise ValueError("Only converged, closed or stale goals can be reopened")
            conn.execute(
                """
                UPDATE goals
                SET status = ?, ttl_expires_at = ?, revision = revision + 1, updated_at = ?
                WHERE workspace_id = ? AND goal_id = ?
                """,
                (
                    GoalStatus.ACTIVE.value,
                    _dt_to_iso(ttl_expires_at),
                    _dt_to_iso(updated_at),
                    workspace_id,
                    goal_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            assert updated is not None
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return self._row_to_goal(updated)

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
    ) -> Goal:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Goal '{goal_id}' not found")
            existing = self._row_to_goal(row)
            if expected_revision is not None and existing.revision != expected_revision:
                raise RevisionConflictError(
                    goal_id,
                    expected_revision,
                    existing.revision,
                    {"visibility": existing.visibility.value, "title": existing.title},
                )
            stored_acls = (
                list(dict.fromkeys(acl_principals))
                if visibility == VisibilityScope.PROJECT_ACL
                else []
            )
            conn.execute(
                """
                UPDATE goals
                SET visibility = ?, acl_principals_json = ?, revision = revision + 1, updated_at = ?
                WHERE workspace_id = ? AND goal_id = ?
                """,
                (
                    visibility.value,
                    json.dumps(stored_acls),
                    _dt_to_iso(updated_at),
                    workspace_id,
                    goal_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            assert updated is not None
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return self._row_to_goal(updated)

    def _insert_goal_row(self, conn: sqlite3.Connection, goal: Goal) -> None:
        conn.execute(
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

    def _insert_artifact_row(self, conn: sqlite3.Connection, artifact: Artifact) -> None:
        conn.execute(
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

    def create_goal_and_artifact(
        self,
        goal: Goal,
        artifact: Artifact,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
        idempotency_key: str | None = None,
        request_hash: str | None = None,
    ) -> tuple[Goal, Artifact, bool]:
        with self._write_tx() as conn:
            replay = self._check_and_save_idempotency(
                conn,
                workspace_id=goal.workspace_id,
                operation="publish_create",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replay is not None:
                g_row = conn.execute(
                    "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                    (goal.workspace_id, replay["goal_id"]),
                ).fetchone()
                a_row = conn.execute(
                    "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                    (goal.workspace_id, replay["artifact_id"]),
                ).fetchone()
                if g_row and a_row:
                    return self._row_to_goal(g_row), self._row_to_artifact(a_row), True

            self._insert_goal_row(conn, goal)
            self._insert_artifact_row(conn, artifact)
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            self._store_idempotency(
                conn,
                workspace_id=goal.workspace_id,
                operation="publish_create",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                response_payload={"goal_id": goal.goal_id, "artifact_id": artifact.artifact_id},
                created_at=goal.created_at,
            )
        return goal, artifact, False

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
    ) -> tuple[Goal, Artifact, bool]:
        with self._write_tx() as conn:
            replay = self._check_and_save_idempotency(
                conn,
                workspace_id=workspace_id,
                operation=f"publish_update:{goal_id}",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replay is not None:
                g_row = conn.execute(
                    "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                    (workspace_id, replay["goal_id"]),
                ).fetchone()
                a_row = conn.execute(
                    "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                    (workspace_id, replay["artifact_id"]),
                ).fetchone()
                if g_row and a_row:
                    return self._row_to_goal(g_row), self._row_to_artifact(a_row), True

            existing_row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            if not existing_row:
                raise NotFoundError(f"Goal '{goal_id}' not found")
            existing = self._row_to_goal(existing_row)
            if existing.status == GoalStatus.CLOSED or (
                existing.status == GoalStatus.CONVERGED and not allow_converged
            ):
                raise ValueError(
                    f"Goal '{goal_id}' is {existing.status.value} and cannot accept new artifacts"
                )
            if existing.revision != expected_revision:
                recent_arts = [
                    self._row_to_artifact(r)
                    for r in conn.execute(
                        "SELECT * FROM artifacts WHERE workspace_id = ? AND goal_id = ? "
                        "ORDER BY revision DESC LIMIT 3",
                        (workspace_id, goal_id),
                    ).fetchall()
                ]
                raise RevisionConflictError(
                    resource_id=goal_id,
                    expected_revision=expected_revision,
                    current_revision=existing.revision,
                    current_snapshot={
                        "title": existing.title,
                        "summary": existing.summary,
                        "status": existing.status.value,
                        "updated_at": existing.updated_at.isoformat(),
                        "latest_proposals": [
                            {
                                "author_user": a.author_user,
                                "author_agent": a.author_agent,
                                "proposed_option": a.structured_body.proposed_option,
                                "constraints": a.structured_body.constraints[:5],
                            }
                            for a in recent_arts
                        ],
                    },
                )

            new_summary = summary if summary else existing.summary
            new_tags = (
                list(dict.fromkeys(existing.domain_tags + domain_tags))[:6]
                if domain_tags
                else existing.domain_tags
            )
            now_iso = _dt_to_iso(artifact.updated_at)
            new_status = (
                GoalStatus.ACTIVE.value
                if existing.status == GoalStatus.STALE
                else existing.status.value
            )
            cur = conn.execute(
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

            self._insert_artifact_row(conn, artifact)
            updated_row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            assert updated_row is not None
            updated_goal = self._row_to_goal(updated_row)

            if event is not None:
                event_with_rev = event.model_copy(
                    update={"payload": {**event.payload, "goal_revision": updated_goal.revision}}
                )
                self._insert_event_in_tx(conn, event_with_rev)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            self._store_idempotency(
                conn,
                workspace_id=workspace_id,
                operation=f"publish_update:{goal_id}",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                response_payload={
                    "goal_id": updated_goal.goal_id,
                    "artifact_id": artifact.artifact_id,
                },
                created_at=artifact.created_at,
            )
        return updated_goal, artifact, False

    def list_artifacts(self, workspace_id: str, goal_id: str, limit: int = 100) -> list[Artifact]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM artifacts
                WHERE workspace_id = ? AND goal_id = ?
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (workspace_id, goal_id, limit),
            ).fetchall()
        return [self._row_to_artifact(r) for r in rows]

    def get_artifact(self, workspace_id: str, artifact_id: str) -> Artifact | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                (workspace_id, artifact_id),
            ).fetchone()
        return self._row_to_artifact(row) if row else None

    def list_goal_participants(self, workspace_id: str, goal_id: str) -> list[str]:
        with self._lock:
            goal_row = self._conn.execute(
                "SELECT owner_user FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchone()
            art_rows = self._conn.execute(
                "SELECT DISTINCT author_user FROM artifacts WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchall()
            crit_rows = self._conn.execute(
                "SELECT DISTINCT author_user FROM critiques WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, goal_id),
            ).fetchall()
        users = {r["author_user"] for r in art_rows} | {r["author_user"] for r in crit_rows}
        if goal_row:
            users.add(goal_row["owner_user"])
        return sorted(users)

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
    ) -> Artifact:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                (workspace_id, artifact_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Artifact '{artifact_id}' not found")
            art = self._row_to_artifact(row)
            if (
                art.verification_state == VerificationState.HUMAN_CONFIRMED
                and target_state == VerificationState.CI_VERIFIED
            ):
                raise ValueError("Cannot downgrade HUMAN_CONFIRMED artifact to CI_VERIFIED")
            if expected_revision is not None and art.revision != expected_revision:
                raise RevisionConflictError(
                    resource_id=artifact_id,
                    expected_revision=expected_revision,
                    current_revision=art.revision,
                    current_snapshot={"verification_state": art.verification_state.value},
                )
            now_iso = _dt_to_iso(confirmed_at)
            cur = conn.execute(
                """
                UPDATE artifacts
                SET verification_state = ?, confirmed_by = ?, confirmed_at = ?,
                    revision = revision + 1, updated_at = ?
                WHERE workspace_id = ? AND artifact_id = ? AND revision = ?
                """,
                (
                    target_state.value,
                    confirmed_by,
                    now_iso,
                    now_iso,
                    workspace_id,
                    artifact_id,
                    art.revision,
                ),
            )
            if cur.rowcount != 1:
                raise RevisionConflictError(artifact_id, art.revision, art.revision)
            updated = conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = ? AND artifact_id = ?",
                (workspace_id, artifact_id),
            ).fetchone()
            assert updated is not None
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return self._row_to_artifact(updated)

    def add_critique(
        self,
        critique: CritiqueEntry,
        max_rounds: int,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
        idempotency_key: str | None = None,
        request_hash: str | None = None,
    ) -> tuple[CritiqueEntry, bool, bool]:
        escalated = False
        with self._write_tx() as conn:
            replay = self._check_and_save_idempotency(
                conn,
                workspace_id=critique.workspace_id,
                operation=f"critique:{critique.artifact_id}",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replay is not None:
                c_row = conn.execute(
                    "SELECT * FROM critiques WHERE workspace_id = ? AND critique_id = ?",
                    (critique.workspace_id, replay["critique_id"]),
                ).fetchone()
                if c_row:
                    stored_old = self._row_to_critique(c_row)
                    return (
                        stored_old,
                        stored_old.status == CritiqueStatus.DISPUTED_NEEDS_HUMAN,
                        True,
                    )

            max_row = conn.execute(
                """
                SELECT COALESCE(MAX(round_number), 0) AS max_r FROM critiques
                WHERE workspace_id = ? AND artifact_id = ?
                """,
                (critique.workspace_id, critique.artifact_id),
            ).fetchone()
            round_num = int(max_row["max_r"]) + 1 if max_row else 1
            status = critique.status
            outstanding = conn.execute(
                """
                SELECT COUNT(*) FROM (
                    SELECT author_user, evidence_ref FROM critiques
                    WHERE workspace_id=? AND artifact_id=? AND acknowledged_at IS NULL
                    UNION SELECT ?, ?
                )
                """,
                (
                    critique.workspace_id,
                    critique.artifact_id,
                    critique.author_user,
                    critique.evidence_ref,
                ),
            ).fetchone()[0]
            if outstanding > max_rounds:
                status = CritiqueStatus.DISPUTED_NEEDS_HUMAN
                escalated = True

            stored = critique.model_copy(update={"round_number": round_num, "status": status})
            conn.execute(
                """
                INSERT INTO critiques (
                    critique_id, goal_id, artifact_id, workspace_id, author_user,
                    author_agent, kind, round_number, status, evidence_ref,
                    summary, proposed_alternative, acknowledged_by, acknowledged_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    stored.acknowledged_by,
                    _dt_to_iso(stored.acknowledged_at) if stored.acknowledged_at else None,
                    _dt_to_iso(stored.created_at),
                ),
            )
            if event is not None:
                updated_event = event.model_copy(
                    update={
                        "event_type": "DISPUTED_NEEDS_HUMAN" if escalated else "CRITIQUE_POSTED",
                        "payload": {
                            **event.payload,
                            "round_number": stored.round_number,
                            "status": stored.status.value,
                        },
                    }
                )
                self._insert_event_in_tx(conn, updated_event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            self._store_idempotency(
                conn,
                workspace_id=critique.workspace_id,
                operation=f"critique:{critique.artifact_id}",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                response_payload={"critique_id": stored.critique_id},
                created_at=stored.created_at,
            )
        return stored, escalated, False

    def get_critique(self, workspace_id: str, critique_id: str) -> CritiqueEntry | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM critiques WHERE workspace_id = ? AND critique_id = ?",
                (workspace_id, critique_id),
            ).fetchone()
        return self._row_to_critique(row) if row else None

    def acknowledge_critique(
        self,
        workspace_id: str,
        critique_id: str,
        acknowledged_by: str,
        acknowledged_at: datetime,
        *,
        audit: AuditRecord | None = None,
    ) -> CritiqueEntry:
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE critiques
                SET status = ?, acknowledged_by = ?, acknowledged_at = ?
                WHERE workspace_id = ? AND critique_id = ?
                """,
                (
                    CritiqueStatus.ACKNOWLEDGED.value,
                    acknowledged_by,
                    _dt_to_iso(acknowledged_at),
                    workspace_id,
                    critique_id,
                ),
            )
            if cur.rowcount != 1:
                raise NotFoundError(f"Critique '{critique_id}' not found")
            row = conn.execute(
                "SELECT * FROM critiques WHERE workspace_id = ? AND critique_id = ?",
                (workspace_id, critique_id),
            ).fetchone()
            assert row is not None
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return self._row_to_critique(row)

    def list_critiques(
        self, workspace_id: str, goal_id: str, limit: int = 100
    ) -> list[CritiqueEntry]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM critiques
                WHERE workspace_id = ? AND goal_id = ?
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (workspace_id, goal_id, limit),
            ).fetchall()
        return [self._row_to_critique(r) for r in rows]

    def set_human_opinion(
        self,
        opinion: HumanOpinion,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> HumanOpinion:
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO human_opinions (
                    opinion_id, goal_id, workspace_id, user_id, opinion,
                    preferred_option, risk_notes, authored_by_human, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (workspace_id, goal_id, user_id) DO UPDATE SET
                    opinion = excluded.opinion,
                    preferred_option = excluded.preferred_option,
                    risk_notes = excluded.risk_notes,
                    authored_by_human = excluded.authored_by_human,
                    updated_at = excluded.updated_at
                """,
                (
                    opinion.opinion_id,
                    opinion.goal_id,
                    opinion.workspace_id,
                    opinion.user_id,
                    opinion.opinion,
                    opinion.preferred_option,
                    opinion.risk_notes,
                    1 if opinion.authored_by_human else 0,
                    _dt_to_iso(opinion.created_at),
                    _dt_to_iso(opinion.updated_at),
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM human_opinions
                WHERE workspace_id = ? AND goal_id = ? AND user_id = ?
                """,
                (opinion.workspace_id, opinion.goal_id, opinion.user_id),
            ).fetchone()
            assert row is not None
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return self._row_to_opinion(row)

    def list_human_opinions(
        self, workspace_id: str, goal_id: str, limit: int = 100
    ) -> list[HumanOpinion]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM human_opinions
                WHERE workspace_id = ? AND goal_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (workspace_id, goal_id, limit),
            ).fetchall()
        return [self._row_to_opinion(r) for r in rows]

    def record_human_decision(
        self,
        decision: HumanDecision,
        new_goal_status: GoalStatus | None = None,
        expected_revision: int | None = None,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> HumanDecision:
        with self._write_tx() as conn:
            goal_row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (decision.workspace_id, decision.goal_id),
            ).fetchone()
            if not goal_row:
                raise NotFoundError(f"Goal '{decision.goal_id}' not found")
            existing = self._row_to_goal(goal_row)
            if expected_revision is not None and existing.revision != expected_revision:
                raise RevisionConflictError(
                    decision.goal_id,
                    expected_revision,
                    existing.revision,
                    {"status": existing.status.value, "title": existing.title},
                )
            next_rev = existing.revision + 1
            status_val = new_goal_status.value if new_goal_status else existing.status.value

            if decision.status == DecisionStatus.HUMAN_CONFIRMED:
                cur = conn.execute(
                    """
                    UPDATE goals
                    SET revision = ?, status = ?, updated_at = ?
                    WHERE workspace_id = ? AND goal_id = ? AND revision = ?
                    """,
                    (
                        next_rev,
                        status_val,
                        _dt_to_iso(decision.created_at),
                        decision.workspace_id,
                        decision.goal_id,
                        existing.revision,
                    ),
                )
                if cur.rowcount != 1:
                    raise RevisionConflictError(
                        decision.goal_id, existing.revision, existing.revision
                    )
                stored_rev = next_rev
                if new_goal_status == GoalStatus.CONVERGED:
                    self._acknowledge_disputed_in_tx(
                        conn,
                        decision.workspace_id,
                        decision.goal_id,
                        decision.decided_by,
                        decision.created_at,
                    )
            else:
                stored_rev = existing.revision

            stored = decision.model_copy(update={"goal_revision": stored_rev})
            conn.execute(
                """
                INSERT INTO human_decisions (
                    decision_id, goal_id, workspace_id, decided_by, proposed_by_agent,
                    status, decision_summary, rationale, accepted_constraints_json,
                    rejected_options_json, resolved_questions_json, goal_revision,
                    created_at, confirmed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stored.decision_id,
                    stored.goal_id,
                    stored.workspace_id,
                    stored.decided_by,
                    stored.proposed_by_agent,
                    stored.status.value,
                    stored.decision_summary,
                    stored.rationale,
                    json.dumps(stored.accepted_constraints),
                    json.dumps(stored.rejected_options),
                    json.dumps(stored.resolved_questions),
                    stored.goal_revision,
                    _dt_to_iso(stored.created_at),
                    _dt_to_iso(stored.confirmed_at) if stored.confirmed_at else None,
                ),
            )
            if event is not None:
                ev = event.model_copy(
                    update={"payload": {**event.payload, "goal_revision": stored.goal_revision}}
                )
                self._insert_event_in_tx(conn, ev)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return stored

    def _acknowledge_disputed_in_tx(
        self,
        conn: sqlite3.Connection,
        workspace_id: str,
        goal_id: str,
        acknowledged_by: str,
        acknowledged_at: datetime,
    ) -> None:
        conn.execute(
            """
            UPDATE critiques
            SET status = ?, acknowledged_by = ?, acknowledged_at = ?
            WHERE workspace_id = ? AND goal_id = ? AND status = ?
            """,
            (
                CritiqueStatus.ACKNOWLEDGED.value,
                acknowledged_by,
                _dt_to_iso(acknowledged_at),
                workspace_id,
                goal_id,
                CritiqueStatus.DISPUTED_NEEDS_HUMAN.value,
            ),
        )

    def get_decision(self, workspace_id: str, decision_id: str) -> HumanDecision | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM human_decisions WHERE workspace_id = ? AND decision_id = ?",
                (workspace_id, decision_id),
            ).fetchone()
        return self._row_to_decision(row) if row else None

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
    ) -> HumanDecision:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM human_decisions WHERE workspace_id = ? AND decision_id = ?",
                (workspace_id, decision_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Decision '{decision_id}' not found")
            dec = self._row_to_decision(row)
            if dec.status != DecisionStatus.PENDING_HUMAN:
                raise ValueError(f"Decision '{decision_id}' is already {dec.status.value}")

            goal_row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = ? AND goal_id = ?",
                (workspace_id, dec.goal_id),
            ).fetchone()
            if not goal_row:
                raise NotFoundError(f"Goal '{dec.goal_id}' not found")
            existing_goal = self._row_to_goal(goal_row)

            stored_rev = existing_goal.revision
            if status == DecisionStatus.HUMAN_CONFIRMED:
                if existing_goal.status == GoalStatus.CLOSED and new_goal_status is None:
                    raise ValueError(f"Goal '{existing_goal.goal_id}' is CLOSED")
                stored_rev = existing_goal.revision + 1
                next_goal_status = (
                    new_goal_status.value if new_goal_status else existing_goal.status.value
                )
                cur = conn.execute(
                    """
                    UPDATE goals SET revision = ?, status = ?, updated_at = ?
                    WHERE workspace_id = ? AND goal_id = ? AND revision = ?
                    """,
                    (
                        stored_rev,
                        next_goal_status,
                        _dt_to_iso(confirmed_at),
                        workspace_id,
                        dec.goal_id,
                        existing_goal.revision,
                    ),
                )
                if cur.rowcount != 1:
                    raise RevisionConflictError(
                        dec.goal_id, existing_goal.revision, existing_goal.revision
                    )
                if new_goal_status == GoalStatus.CONVERGED:
                    self._acknowledge_disputed_in_tx(
                        conn, workspace_id, dec.goal_id, decided_by, confirmed_at
                    )

            conn.execute(
                """
                UPDATE human_decisions
                SET decided_by = ?, status = ?, goal_revision = ?, confirmed_at = ?
                WHERE workspace_id = ? AND decision_id = ?
                """,
                (
                    decided_by,
                    status.value,
                    stored_rev,
                    _dt_to_iso(confirmed_at),
                    workspace_id,
                    decision_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM human_decisions WHERE workspace_id = ? AND decision_id = ?",
                (workspace_id, decision_id),
            ).fetchone()
            assert updated is not None
            if event is not None:
                ev = event.model_copy(
                    update={"payload": {**event.payload, "goal_revision": stored_rev}}
                )
                self._insert_event_in_tx(conn, ev)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return self._row_to_decision(updated)

    def review_summaries(self, workspace_id: str, goal_ids: list[str]) -> list[dict[str, Any]]:
        if not goal_ids:
            return []
        placeholders = ",".join("?" for _ in goal_ids)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT goal_id, status, decision_summary, updated_at, total FROM (
                    SELECT goal_id, status, decision_summary,
                           COALESCE(confirmed_at, created_at) AS updated_at,
                           COUNT(*) OVER (PARTITION BY goal_id, status) AS total,
                           ROW_NUMBER() OVER (
                               PARTITION BY goal_id, status
                               ORDER BY COALESCE(confirmed_at, created_at) DESC, decision_id
                           ) AS position
                    FROM human_decisions
                    WHERE workspace_id = ? AND goal_id IN ({placeholders})
                      AND status IN (?, ?)
                ) WHERE position = 1 ORDER BY updated_at DESC
                """,
                (
                    workspace_id,
                    *goal_ids,
                    DecisionStatus.PENDING_HUMAN,
                    DecisionStatus.HUMAN_CONFIRMED,
                ),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_decisions(
        self,
        workspace_id: str,
        goal_id: str,
        since_revision: int = 0,
        *,
        include_pending: bool = False,
        limit: int = 100,
    ) -> list[HumanDecision]:
        with self._lock:
            if include_pending:
                rows = self._conn.execute(
                    """
                    SELECT * FROM human_decisions
                    WHERE workspace_id = ? AND goal_id = ? AND goal_revision >= ?
                      AND status != ?
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (
                        workspace_id,
                        goal_id,
                        since_revision,
                        DecisionStatus.REJECTED.value,
                        limit,
                    ),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM human_decisions
                    WHERE workspace_id = ? AND goal_id = ? AND goal_revision > ?
                      AND status = ?
                    ORDER BY goal_revision ASC
                    LIMIT ?
                    """,
                    (
                        workspace_id,
                        goal_id,
                        since_revision,
                        DecisionStatus.HUMAN_CONFIRMED.value,
                        limit,
                    ),
                ).fetchall()
        return [self._row_to_decision(r) for r in rows]

    def create_grant(
        self,
        grant: ClarificationGrant,
        *,
        event: OutboxEvent | None = None,
        audit: AuditRecord | None = None,
    ) -> ClarificationGrant:
        with self._write_tx() as conn:
            pending = conn.execute(
                """
                SELECT COUNT(*) FROM clarification_grants
                WHERE workspace_id=? AND artifact_id=? AND requester_user=?
                    AND status=? AND expires_at>?
                """,
                (
                    grant.workspace_id,
                    grant.artifact_id,
                    grant.requester_user,
                    GrantStatus.PENDING_CONSENT.value,
                    _dt_to_iso(grant.created_at),
                ),
            ).fetchone()[0]
            if pending >= 3:
                raise ValueError("At most 3 pending requests per requester and artifact")
            conn.execute(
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
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
        return grant

    def get_grant(self, workspace_id: str, grant_id: str) -> ClarificationGrant | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM clarification_grants WHERE workspace_id = ? AND grant_id = ?",
                (workspace_id, grant_id),
            ).fetchone()
        return self._row_to_grant(row) if row else None

    def find_latest_grant(
        self, workspace_id: str, artifact_id: str, requester_user: str, question: str
    ) -> ClarificationGrant | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM clarification_grants
                WHERE workspace_id = ? AND artifact_id = ? AND requester_user = ? AND question = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT 1
                """,
                (workspace_id, artifact_id, requester_user, question),
            ).fetchone()
        return self._row_to_grant(row) if row else None

    def list_grants(
        self,
        workspace_id: str,
        *,
        goal_id: str | None = None,
        granter_user: str | None = None,
        participant_user: str | None = None,
        status: GrantStatus | None = None,
        limit: int = 50,
    ) -> list[ClarificationGrant]:
        clauses = ["workspace_id = ?"]
        params: list[object] = [workspace_id]
        if goal_id:
            clauses.append("goal_id = ?")
            params.append(goal_id)
        if granter_user:
            clauses.append("granter_user = ?")
            params.append(granter_user)
        if participant_user:
            clauses.append("(granter_user = ? OR requester_user = ?)")
            params.extend([participant_user, participant_user])
        if status:
            clauses.append("status = ?")
            params.append(status.value)
        params.append(limit)
        sql = (
            "SELECT * FROM clarification_grants WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at DESC LIMIT ?"
        )
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_grant(r) for r in rows]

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
    ) -> ClarificationGrant:
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE clarification_grants
                SET status = ?, response_extract = ?, resolved_at = ?
                WHERE workspace_id = ? AND grant_id = ? AND status = ?
                """,
                (
                    status.value,
                    response_extract,
                    _dt_to_iso(resolved_at),
                    workspace_id,
                    grant_id,
                    GrantStatus.PENDING_CONSENT.value,
                ),
            )
            if cur.rowcount != 1:
                existing = conn.execute(
                    "SELECT status FROM clarification_grants "
                    "WHERE workspace_id = ? AND grant_id = ?",
                    (workspace_id, grant_id),
                ).fetchone()
                if not existing:
                    raise NotFoundError(f"Grant '{grant_id}' not found")
                raise ValueError(f"Grant '{grant_id}' is already {existing['status']}")
            row = conn.execute(
                "SELECT * FROM clarification_grants WHERE workspace_id = ? AND grant_id = ?",
                (workspace_id, grant_id),
            ).fetchone()
            assert row is not None
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return self._row_to_grant(row)

    def consume_grant(
        self,
        workspace_id: str,
        grant_id: str,
        now: datetime,
        *,
        audit: AuditRecord | None = None,
    ) -> ClarificationGrant | None:
        now_iso = _dt_to_iso(now)
        with self._write_tx() as conn:
            row = conn.execute(
                """
                SELECT * FROM clarification_grants
                WHERE workspace_id = ? AND grant_id = ? AND status = ? AND expires_at > ?
                """,
                (workspace_id, grant_id, GrantStatus.APPROVED.value, now_iso),
            ).fetchone()
            if not row:
                return None
            grant = self._row_to_grant(row)
            # Atomically consume and scrub extract from storage on single-use read.
            cur = conn.execute(
                """
                UPDATE clarification_grants
                SET status = ?, response_extract = NULL
                WHERE workspace_id = ? AND grant_id = ? AND status = ? AND expires_at > ?
                """,
                (
                    GrantStatus.CONSUMED.value,
                    workspace_id,
                    grant_id,
                    GrantStatus.APPROVED.value,
                    now_iso,
                ),
            )
            if cur.rowcount != 1:
                return None
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            return grant.model_copy(update={"status": GrantStatus.CONSUMED})

    def append_event(self, event: OutboxEvent) -> OutboxEvent:
        with self._write_tx() as conn:
            self._insert_event_in_tx(conn, event)
        return event

    def list_events(
        self,
        workspace_id: str,
        target_user: str | None = None,
        undelivered_only: bool = False,
        limit: int = 50,
        *,
        viewer_groups: list[str] | None = None,
        mark_delivered: bool = False,
    ) -> list[OutboxEvent]:
        clauses = ["e.workspace_id = ?"]
        params: list[object] = [workspace_id]
        if target_user is not None:
            visibility, bindings = self._visibility_sql(target_user, viewer_groups)
            clauses.extend(
                [
                    "EXISTS (SELECT 1 FROM json_each(e.target_users_json) WHERE value IN (?, '*'))",
                    "EXISTS (SELECT 1 FROM goals g WHERE g.workspace_id=e.workspace_id "
                    f"AND g.goal_id=e.goal_id AND {visibility})",
                ]
            )
            params.extend([target_user, *bindings])
        order = "ASC" if undelivered_only else "DESC"
        with self._write_tx() if mark_delivered else self._lock:
            cursor = self._conn.execute(
                """
                SELECT e.rowid FROM event_cursors c
                JOIN outbox_events e ON e.event_id=c.last_event_id
                WHERE c.workspace_id=? AND c.user_id=?
                """,
                (workspace_id, target_user),
            ).fetchone()
            last_row = cursor[0] if cursor else 0
            if undelivered_only:
                clauses.append("e.rowid > ?")
                params.append(last_row)
            sql = f"""
                SELECT e.*, e.rowid <= ? AS seen FROM outbox_events e
                WHERE {" AND ".join(clauses)}
                ORDER BY e.rowid {order} LIMIT ?
            """
            rows = self._conn.execute(sql, (last_row, *params, max(1, min(limit, 100)))).fetchall()
            events = [self._row_to_event(r) for r in rows]
            if mark_delivered and target_user and rows and not rows[0]["seen"]:
                last = rows[-1] if undelivered_only else rows[0]
                self._conn.execute(
                    """
                    INSERT INTO event_cursors VALUES (?,?,?,?)
                    ON CONFLICT(workspace_id,user_id) DO UPDATE SET
                        last_seen_at=excluded.last_seen_at, last_event_id=excluded.last_event_id
                    """,
                    (workspace_id, target_user, last["created_at"], last["event_id"]),
                )
            return events

    def claim_pending_events(
        self,
        workspace_id: str,
        worker_id: str,
        now: datetime,
        lease_seconds: int = 30,
        limit: int = 25,
    ) -> list[OutboxEvent]:
        now_iso = _dt_to_iso(now)
        lease_until_iso = _dt_to_iso(now + timedelta(seconds=lease_seconds))
        with self._write_tx() as conn:
            rows = conn.execute(
                """
                SELECT * FROM outbox_events
                WHERE workspace_id = ?
                  AND webhook_status = ?
                  AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
                  AND (claimed_until IS NULL OR claimed_until <= ?)
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (workspace_id, OutboxStatus.PENDING.value, now_iso, now_iso, limit),
            ).fetchall()
            claimed: list[OutboxEvent] = []
            for r in rows:
                cur = conn.execute(
                    """
                    UPDATE outbox_events
                    SET claimed_by = ?, claimed_until = ?
                    WHERE event_id = ? AND (claimed_until IS NULL OR claimed_until <= ?)
                    """,
                    (worker_id, lease_until_iso, r["event_id"], now_iso),
                )
                if cur.rowcount == 1:
                    claimed.append(
                        self._row_to_event(r).model_copy(
                            update={
                                "claimed_by": worker_id,
                                "claimed_until": _iso_to_dt(lease_until_iso),
                            }
                        )
                    )
            return claimed

    def record_webhook_delivery_attempt(
        self,
        event_id: str,
        worker_id: str,
        status: OutboxStatus,
        next_attempt_at: datetime | None,
        error: str | None = None,
    ) -> None:
        with self._write_tx() as conn:
            conn.execute(
                """
                UPDATE outbox_events
                SET webhook_status = ?,
                    delivery_attempts = delivery_attempts + 1,
                    next_attempt_at = ?,
                    claimed_by = NULL,
                    claimed_until = NULL,
                    last_error = ?
                WHERE event_id = ? AND (claimed_by = ? OR claimed_by IS NULL)
                """,
                (
                    status.value,
                    _dt_to_iso(next_attempt_at) if next_attempt_at else None,
                    error,
                    event_id,
                    worker_id,
                ),
            )

    def is_target_delivered(self, event_id: str, target_url: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM webhook_deliveries WHERE event_id = ? AND target_url = ?",
                (event_id, target_url),
            ).fetchone()
        return row is not None

    def mark_target_delivered(self, event_id: str, target_url: str, delivered_at: datetime) -> None:
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO webhook_deliveries (event_id, target_url, delivered_at)
                VALUES (?, ?, ?)
                """,
                (event_id, target_url, _dt_to_iso(delivered_at)),
            )

    def get_outbox_stats(self, workspace_id: str) -> dict[str, int]:
        counts = {s.value: 0 for s in OutboxStatus}
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT webhook_status, COUNT(*) AS cnt
                FROM outbox_events
                WHERE workspace_id = ?
                GROUP BY webhook_status
                """,
                (workspace_id,),
            ).fetchall()
        for row in rows:
            status_key = str(row["webhook_status"])
            if status_key in counts:
                counts[status_key] = int(row["cnt"])
        return counts

    def append_audit(self, record: AuditRecord) -> None:
        with self._write_tx() as conn:
            self._insert_audit_in_tx(conn, record)

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM audit_logs
                WHERE workspace_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (workspace_id, max(1, min(limit, 500))),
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

    def register_replay_nonce(
        self, namespace: str, nonce_key: str, expires_at: datetime, now: datetime
    ) -> bool:
        now_iso = _dt_to_iso(now)
        exp_iso = _dt_to_iso(expires_at)
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                INSERT INTO replay_nonces (namespace, nonce_key, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(namespace,nonce_key) DO UPDATE SET expires_at=excluded.expires_at
                WHERE replay_nonces.expires_at <= ?
                """,
                (namespace, nonce_key, exp_iso, now_iso),
            )
            return int(cur.rowcount) == 1

    def revoke_oauth_client(self, client_id: str, user_id: str | None = None) -> tuple[int, int]:
        with self._write_tx() as conn:
            if user_id is not None:
                owners = conn.execute(
                    """
                    SELECT DISTINCT COALESCE(json_extract(payload_json,'$.principal.user_id'),
                        json_extract(payload_json,'$.subject'),'')
                    FROM oauth_records
                    WHERE namespace='oauth_refresh' AND json_extract(payload_json,'$.client_id')=?
                        AND (expires_at IS NULL OR expires_at > ?)
                    LIMIT 2
                    """,
                    (client_id, _dt_to_iso(utc_now())),
                ).fetchall()
                if len(owners) != 1 or owners[0][0] != user_id:
                    raise AuthorizationError(
                        "Only the sole active user or an admin can revoke this OAuth client"
                    )
            clients = conn.execute(
                "DELETE FROM oauth_records WHERE namespace='oauth_client' AND record_key=?",
                (client_id,),
            ).rowcount
            sessions = conn.execute(
                "DELETE FROM oauth_records WHERE namespace='oauth_refresh' "
                "AND json_extract(payload_json,'$.client_id')=?",
                (client_id,),
            ).rowcount
            return clients, sessions

    def put_oauth_record(
        self,
        namespace: str,
        record_key: str,
        payload: dict[str, Any],
        expires_at: datetime | None = None,
    ) -> None:
        exp_iso = _dt_to_iso(expires_at) if expires_at is not None else None
        raw = json.dumps(payload, separators=(",", ":"), default=str)
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO oauth_records (namespace, record_key, payload_json, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (namespace, record_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (namespace, record_key, raw, exp_iso),
            )

    def get_oauth_record(
        self,
        namespace: str,
        record_key: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        now_iso = _dt_to_iso(now) if now is not None else None
        with self._lock:
            row = self._conn.execute(
                """
                SELECT payload_json, expires_at
                FROM oauth_records
                WHERE namespace = ? AND record_key = ?
                """,
                (namespace, record_key),
            ).fetchone()
        if row is None:
            return None
        if now_iso is not None and row["expires_at"] is not None and row["expires_at"] <= now_iso:
            return None
        loaded: Any = json.loads(row["payload_json"])
        return dict(loaded) if isinstance(loaded, dict) else None

    def consume_oauth_record(
        self,
        namespace: str,
        record_key: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        now_iso = _dt_to_iso(now) if now is not None else None
        with self._write_tx() as conn:
            row = conn.execute(
                """
                SELECT payload_json, expires_at
                FROM oauth_records
                WHERE namespace = ? AND record_key = ?
                """,
                (namespace, record_key),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "DELETE FROM oauth_records WHERE namespace = ? AND record_key = ?",
                (namespace, record_key),
            )
        if now_iso is not None and row["expires_at"] is not None and row["expires_at"] <= now_iso:
            return None
        loaded: Any = json.loads(row["payload_json"])
        return dict(loaded) if isinstance(loaded, dict) else None

    def list_oauth_records(
        self,
        namespace: str,
        now: datetime | None = None,
        limit: int = 100,
    ) -> list[tuple[str, dict[str, Any], datetime | None]]:
        now_iso = _dt_to_iso(now) if now is not None else None
        bounded = max(1, min(limit, 500))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT record_key, payload_json, expires_at
                FROM oauth_records
                WHERE namespace = ?
                ORDER BY record_key ASC
                LIMIT ?
                """,
                (namespace, bounded),
            ).fetchall()
        out: list[tuple[str, dict[str, Any], datetime | None]] = []
        for row in rows:
            exp_raw = row["expires_at"]
            if now_iso is not None and exp_raw is not None and exp_raw <= now_iso:
                continue
            loaded: Any = json.loads(row["payload_json"])
            if isinstance(loaded, dict):
                exp_dt = _iso_to_dt(exp_raw) if exp_raw is not None else None
                out.append((str(row["record_key"]), dict(loaded), exp_dt))
        return out

    def purge_retention(
        self,
        now: datetime,
        *,
        event_retention_days: int = 14,
        audit_retention_days: int = 90,
    ) -> int:
        ev_cutoff = _dt_to_iso(now - timedelta(days=event_retention_days))
        aud_cutoff = _dt_to_iso(now - timedelta(days=audit_retention_days))
        now_iso = _dt_to_iso(now)
        removed = 0
        with self._write_tx() as conn:
            cur1 = conn.execute("DELETE FROM outbox_events WHERE created_at <= ?", (ev_cutoff,))
            removed += conn.execute(
                "DELETE FROM webhook_deliveries WHERE event_id NOT IN "
                "(SELECT event_id FROM outbox_events)"
            ).rowcount
            removed += conn.execute(
                "DELETE FROM idempotency_keys WHERE created_at <= ?", (ev_cutoff,)
            ).rowcount
            removed += conn.execute(
                "DELETE FROM event_cursors WHERE last_seen_at <= ?", (ev_cutoff,)
            ).rowcount
            cur2 = conn.execute(
                "DELETE FROM audit_logs WHERE created_at <= ?",
                (aud_cutoff,),
            )
            cur3 = conn.execute(
                "DELETE FROM replay_nonces WHERE expires_at <= ?",
                (now_iso,),
            )
            cur4 = conn.execute(
                """
                UPDATE clarification_grants
                SET status = ?
                WHERE status = ? AND expires_at <= ?
                """,
                (GrantStatus.EXPIRED.value, GrantStatus.PENDING_CONSENT.value, now_iso),
            )
            cur5 = conn.execute(
                "DELETE FROM oauth_records WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now_iso,),
            )
            removed += int(
                cur1.rowcount + cur2.rowcount + cur3.rowcount + cur4.rowcount + cur5.rowcount
            )
        return removed
