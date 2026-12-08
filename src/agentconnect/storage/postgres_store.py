"""Production PostgreSQL backend using psycopg_pool, GIN indexes, and FOR UPDATE locks."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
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
)
from agentconnect.storage.base import (
    IdempotencyConflictError,
    NotFoundError,
    RevisionConflictError,
)


class PostgresStore:
    """PostgreSQL persistence backend with connection pooling and full SQLite parity."""

    def __init__(self, dsn: str, *, min_size: int = 1, max_size: int = 10) -> None:
        try:
            import psycopg
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL backend requires the optional extra: "
                "pip install 'agentconnect[postgres]'"
            ) from exc
        self._psycopg = psycopg
        self._dict_row = dict_row
        self._dsn = dsn

        def _configure_conn(conn: Any) -> None:
            conn.execute("SET TIME ZONE 'UTC'")

        self._pool: Any = ConnectionPool(
            dsn,
            min_size=min_size,
            max_size=max_size,
            open=True,
            configure=_configure_conn,
            kwargs={"row_factory": dict_row},
        )

    @contextmanager
    def _connection(self) -> Iterator[Any]:
        with self._pool.connection() as conn:
            yield conn

    def ping(self) -> None:
        """Execute lightweight health check query."""
        with self._connection() as conn:
            conn.execute("SELECT 1").fetchone()

    def close(self) -> None:
        """Close the PostgreSQL connection pool cleanly."""
        self._pool.close()

    def init_schema(self) -> None:
        """Initialize tables, indexes, and constraints under an advisory lock."""
        with self._connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(74829104)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS goals (
                    goal_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    origin_node TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    owner_user TEXT NOT NULL,
                    owner_agent TEXT NOT NULL,
                    domain_tags JSONB NOT NULL,
                    visibility TEXT NOT NULL,
                    acl_principals JSONB NOT NULL,
                    status TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    ttl_expires_at TIMESTAMPTZ NOT NULL,
                    external_ref TEXT,
                    created_at TIMESTAMPTZ NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL,
                    search_tsv tsvector GENERATED ALWAYS AS (
                        to_tsvector(
                            'english',
                            coalesce(title, '') || ' ' || coalesce(summary, '')
                            || ' ' || coalesce(domain_tags::text, '')
                        )
                    ) STORED,
                    PRIMARY KEY (workspace_id, goal_id)
                );
                CREATE INDEX IF NOT EXISTS idx_goals_tsv ON goals USING GIN (search_tsv);
                CREATE INDEX IF NOT EXISTS idx_goals_domain_tags
                    ON goals USING GIN (domain_tags);
                CREATE INDEX IF NOT EXISTS idx_goals_acl_principals
                    ON goals USING GIN (acl_principals);
                CREATE INDEX IF NOT EXISTS idx_goals_ws_status_updated
                    ON goals (workspace_id, status, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_goals_ws_status_ttl
                    ON goals (workspace_id, status, ttl_expires_at);
                CREATE INDEX IF NOT EXISTS idx_goals_ws_extref
                    ON goals (workspace_id, external_ref);

                CREATE TABLE IF NOT EXISTS artifacts (
                    artifact_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    origin_node TEXT NOT NULL,
                    type TEXT NOT NULL,
                    author_user TEXT NOT NULL,
                    author_agent TEXT NOT NULL,
                    keywords JSONB NOT NULL,
                    structured_body JSONB NOT NULL,
                    verification_state TEXT NOT NULL,
                    confirmed_by TEXT,
                    confirmed_at TIMESTAMPTZ,
                    revision INTEGER NOT NULL,
                    content_digest TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL,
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
                    acknowledged_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL,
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
                    authored_by_human BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMPTZ NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL,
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
                    status TEXT NOT NULL DEFAULT 'HUMAN_CONFIRMED',
                    decision_summary TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    accepted_constraints JSONB NOT NULL,
                    rejected_options JSONB NOT NULL,
                    resolved_questions JSONB NOT NULL,
                    goal_revision INTEGER NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    confirmed_at TIMESTAMPTZ,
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
                    expires_at TIMESTAMPTZ NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    resolved_at TIMESTAMPTZ,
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

                CREATE TABLE IF NOT EXISTS outbox_events (
                    event_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    actor_user TEXT NOT NULL,
                    target_users JSONB NOT NULL,
                    payload JSONB NOT NULL,
                    delivered BOOLEAN NOT NULL DEFAULT FALSE,
                    webhook_status TEXT NOT NULL DEFAULT 'PENDING',
                    delivery_attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TIMESTAMPTZ,
                    claimed_by TEXT,
                    claimed_until TIMESTAMPTZ,
                    last_error TEXT,
                    created_at TIMESTAMPTZ NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_outbox_ws_status_next
                    ON outbox_events (
                        workspace_id, webhook_status, next_attempt_at, created_at ASC
                    );
                CREATE INDEX IF NOT EXISTS idx_outbox_ws_created
                    ON outbox_events (workspace_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    event_id TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    delivered_at TIMESTAMPTZ NOT NULL,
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
                    details JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ws_created
                    ON audit_logs (workspace_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    workspace_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (workspace_id, operation, idempotency_key)
                );

                CREATE TABLE IF NOT EXISTS replay_nonces (
                    namespace TEXT NOT NULL,
                    nonce_key TEXT NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (namespace, nonce_key)
                );

                CREATE TABLE IF NOT EXISTS oauth_records (
                    namespace TEXT NOT NULL,
                    record_key TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    expires_at TIMESTAMPTZ NULL,
                    PRIMARY KEY (namespace, record_key)
                );
                CREATE INDEX IF NOT EXISTS idx_oauth_records_exp ON oauth_records(expires_at);

                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """
            )
            ver_row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations"
            ).fetchone()
            cur_ver = int(ver_row["v"]) if ver_row and ver_row.get("v") is not None else 0
            if cur_ver == 1:
                conn.execute("ALTER TABLE goals DROP COLUMN IF EXISTS search_tsv")
                conn.execute(
                    """
                    ALTER TABLE goals ADD COLUMN search_tsv tsvector GENERATED ALWAYS AS (
                        to_tsvector(
                            'english',
                            coalesce(title, '') || ' ' || coalesce(summary, '')
                            || ' ' || coalesce(domain_tags::text, '')
                        )
                    ) STORED
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_goals_tsv ON goals USING GIN (search_tsv)"
                )
            conn.execute(
                "INSERT INTO schema_migrations (version) VALUES (2) ON CONFLICT DO NOTHING"
            )
            conn.commit()

    def _row_to_goal(self, row: dict[str, Any]) -> Goal:
        return Goal(
            goal_id=row["goal_id"],
            workspace_id=row["workspace_id"],
            origin_node=row["origin_node"],
            title=row["title"],
            summary=row["summary"],
            owner_user=row["owner_user"],
            owner_agent=row["owner_agent"],
            domain_tags=list(row["domain_tags"]),
            visibility=VisibilityScope(row["visibility"]),
            acl_principals=list(row["acl_principals"]),
            status=GoalStatus(row["status"]),
            revision=int(row["revision"]),
            ttl_expires_at=ensure_utc(row["ttl_expires_at"]),
            external_ref=row["external_ref"],
            created_at=ensure_utc(row["created_at"]),
            updated_at=ensure_utc(row["updated_at"]),
        )

    def _row_to_artifact(self, row: dict[str, Any]) -> Artifact:
        return Artifact(
            artifact_id=row["artifact_id"],
            goal_id=row["goal_id"],
            workspace_id=row["workspace_id"],
            origin_node=row["origin_node"],
            type=ArtifactType(row["type"]),
            author_user=row["author_user"],
            author_agent=row["author_agent"],
            keywords=list(row["keywords"]),
            structured_body=StructuredArtifactBody.model_validate(row["structured_body"]),
            verification_state=VerificationState(row["verification_state"]),
            confirmed_by=row["confirmed_by"],
            confirmed_at=ensure_utc(row["confirmed_at"]) if row["confirmed_at"] else None,
            revision=int(row["revision"]),
            content_digest=row["content_digest"],
            created_at=ensure_utc(row["created_at"]),
            updated_at=ensure_utc(row["updated_at"]),
        )

    def _row_to_critique(self, r: dict[str, Any]) -> CritiqueEntry:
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
            acknowledged_at=(ensure_utc(r["acknowledged_at"]) if r["acknowledged_at"] else None),
            created_at=ensure_utc(r["created_at"]),
        )

    def _row_to_opinion(self, r: dict[str, Any]) -> HumanOpinion:
        return HumanOpinion(
            opinion_id=r["opinion_id"],
            goal_id=r["goal_id"],
            workspace_id=r["workspace_id"],
            user_id=r["user_id"],
            opinion=r["opinion"],
            preferred_option=r["preferred_option"],
            risk_notes=r["risk_notes"],
            authored_by_human=bool(r["authored_by_human"]),
            created_at=ensure_utc(r["created_at"]),
            updated_at=ensure_utc(r["updated_at"]),
        )

    def _row_to_decision(self, r: dict[str, Any]) -> HumanDecision:
        return HumanDecision(
            decision_id=r["decision_id"],
            goal_id=r["goal_id"],
            workspace_id=r["workspace_id"],
            decided_by=r["decided_by"],
            proposed_by_agent=r["proposed_by_agent"],
            status=DecisionStatus(r["status"]),
            decision_summary=r["decision_summary"],
            rationale=r["rationale"],
            accepted_constraints=list(r["accepted_constraints"]),
            rejected_options=list(r["rejected_options"]),
            resolved_questions=dict(r["resolved_questions"]),
            goal_revision=int(r["goal_revision"]),
            created_at=ensure_utc(r["created_at"]),
            confirmed_at=ensure_utc(r["confirmed_at"]) if r["confirmed_at"] else None,
        )

    def _row_to_grant(self, r: dict[str, Any]) -> ClarificationGrant:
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
            expires_at=ensure_utc(r["expires_at"]),
            created_at=ensure_utc(r["created_at"]),
            resolved_at=ensure_utc(r["resolved_at"]) if r["resolved_at"] else None,
        )

    def _row_to_event(self, r: dict[str, Any]) -> OutboxEvent:
        return OutboxEvent(
            event_id=r["event_id"],
            workspace_id=r["workspace_id"],
            event_type=r["event_type"],
            goal_id=r["goal_id"],
            actor_user=r["actor_user"],
            target_users=list(r["target_users"]),
            payload=dict(r["payload"]),
            delivered=bool(r["delivered"]),
            webhook_status=OutboxStatus(r["webhook_status"]),
            delivery_attempts=int(r["delivery_attempts"]),
            next_attempt_at=(ensure_utc(r["next_attempt_at"]) if r["next_attempt_at"] else None),
            claimed_by=r["claimed_by"],
            claimed_until=ensure_utc(r["claimed_until"]) if r["claimed_until"] else None,
            last_error=r["last_error"],
            created_at=ensure_utc(r["created_at"]),
        )

    def _insert_event_in_tx(self, conn: Any, event: OutboxEvent) -> None:
        conn.execute(
            """
            INSERT INTO outbox_events (
                event_id, workspace_id, event_type, goal_id, actor_user,
                target_users, payload, delivered, webhook_status,
                delivery_attempts, next_attempt_at, claimed_by, claimed_until,
                last_error, created_at
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            """,
            (
                event.event_id,
                event.workspace_id,
                event.event_type,
                event.goal_id,
                event.actor_user,
                json.dumps(event.target_users),
                json.dumps(event.payload, default=str),
                event.delivered,
                event.webhook_status.value,
                event.delivery_attempts,
                event.next_attempt_at,
                event.claimed_by,
                event.claimed_until,
                event.last_error,
                event.created_at,
            ),
        )

    def _insert_audit_in_tx(self, conn: Any, record: AuditRecord) -> None:
        conn.execute(
            """
            INSERT INTO audit_logs (
                audit_id, workspace_id, actor_user, actor_agent,
                action, resource_type, resource_id, details, created_at
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                record.created_at,
            ),
        )

    def _check_idempotency(
        self,
        conn: Any,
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
            WHERE workspace_id = %s AND operation = %s AND idempotency_key = %s
            """,
            (workspace_id, operation, idempotency_key),
        ).fetchone()
        if not row:
            return None
        if request_hash and row["request_hash"] != request_hash:
            raise IdempotencyConflictError(
                f"Idempotency key '{idempotency_key}' already used with a different payload"
            )
        return dict(row["response_json"])

    def _store_idempotency(
        self,
        conn: Any,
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
            ) VALUES (%s,%s,%s,%s,%s,%s)
            """,
            (
                workspace_id,
                operation,
                idempotency_key,
                request_hash or "",
                json.dumps(response_payload),
                created_at,
            ),
        )

    def _visibility_sql(
        self, viewer_user: str | None, viewer_groups: list[str] | None
    ) -> tuple[str, list[Any]]:
        if not viewer_user:
            return "TRUE", []
        principals = [viewer_user, f"user:{viewer_user}"]
        for g in viewer_groups or []:
            principals.extend([g, f"group:{g}"])
        unique_principals = list(dict.fromkeys(principals))
        clause = (
            "(visibility = 'TEAM_PUBLIC' OR owner_user = %s OR "
            "(visibility = 'PROJECT_ACL' AND acl_principals ?| %s::text[]))"
        )
        return clause, [viewer_user, unique_principals]

    def decay_stale_goals(self, workspace_id: str, now: datetime, limit: int = 200) -> int:
        now_utc = ensure_utc(now)
        with self._connection() as conn:
            cur = conn.execute(
                """
                UPDATE goals
                SET status = %s, updated_at = %s
                WHERE (workspace_id, goal_id) IN (
                    SELECT workspace_id, goal_id FROM goals
                    WHERE workspace_id = %s AND status = %s AND ttl_expires_at <= %s
                    ORDER BY ttl_expires_at ASC
                    LIMIT %s
                    FOR UPDATE SKIP LOCKED
                )
                """,
                (
                    GoalStatus.STALE.value,
                    now_utc,
                    workspace_id,
                    GoalStatus.ACTIVE.value,
                    now_utc,
                    limit,
                ),
            )
            conn.commit()
            return int(cur.rowcount or 0)

    def search_goals(
        self,
        workspace_id: str,
        query: str | None,
        tags: list[str] | None,
        include_stale: bool,
        limit: int,
        *,
        viewer_user: str | None = None,
        viewer_groups: list[str] | None = None,
    ) -> list[Goal]:
        statuses = [GoalStatus.ACTIVE.value, GoalStatus.CONVERGED.value]
        if include_stale:
            statuses.append(GoalStatus.STALE.value)

        vis_sql, vis_params = self._visibility_sql(viewer_user, viewer_groups)
        clean_tags = [t.strip() for t in (tags or []) if t.strip()]
        has_query = bool(query and query.strip())

        with self._connection() as conn:
            if has_query:
                assert query is not None
                or_terms = " OR ".join(query.strip().split()[:12])
                if clean_tags:
                    rows = conn.execute(
                        f"""
                        SELECT *, ts_rank(search_tsv, websearch_to_tsquery('english', %s)) AS rnk
                        FROM goals
                        WHERE workspace_id = %s
                          AND status = ANY(%s)
                          AND {vis_sql}
                          AND (
                              search_tsv @@ websearch_to_tsquery('english', %s)
                              OR domain_tags ?| %s::text[]
                          )
                        ORDER BY rnk DESC, updated_at DESC
                        LIMIT %s
                        """,
                        (
                            or_terms,
                            workspace_id,
                            statuses,
                            *vis_params,
                            or_terms,
                            clean_tags,
                            limit * 2,
                        ),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        f"""
                        SELECT *, ts_rank(search_tsv, websearch_to_tsquery('english', %s)) AS rnk
                        FROM goals
                        WHERE workspace_id = %s
                          AND status = ANY(%s)
                          AND {vis_sql}
                          AND search_tsv @@ websearch_to_tsquery('english', %s)
                        ORDER BY rnk DESC, updated_at DESC
                        LIMIT %s
                        """,
                        (or_terms, workspace_id, statuses, *vis_params, or_terms, limit * 2),
                    ).fetchall()
            elif clean_tags:
                rows = conn.execute(
                    f"""
                    SELECT * FROM goals
                    WHERE workspace_id = %s
                      AND status = ANY(%s)
                      AND {vis_sql}
                      AND domain_tags ?| %s::text[]
                    ORDER BY updated_at DESC
                    LIMIT %s
                    """,
                    (workspace_id, statuses, *vis_params, clean_tags, limit * 2),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    SELECT * FROM goals
                    WHERE workspace_id = %s
                      AND status = ANY(%s)
                      AND {vis_sql}
                    ORDER BY updated_at DESC
                    LIMIT %s
                    """,
                    (workspace_id, statuses, *vis_params, limit * 2),
                ).fetchall()

        goals = [self._row_to_goal(r) for r in rows]
        if clean_tags:
            want = {t.lower() for t in clean_tags}
            goals.sort(
                key=lambda g: (
                    -len(want & {dt.lower() for dt in g.domain_tags}),
                    -g.updated_at.timestamp(),
                )
            )
        return goals[:limit]

    def list_active_goals(self, workspace_id: str, limit: int = 100) -> list[Goal]:
        statuses = [GoalStatus.ACTIVE.value, GoalStatus.STALE.value, GoalStatus.CONVERGED.value]
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s "
                "AND status = ANY(%s) ORDER BY updated_at DESC LIMIT %s",
                (workspace_id, statuses, limit),
            ).fetchall()
        return [self._row_to_goal(r) for r in rows]

    def get_goal(self, workspace_id: str, goal_id: str) -> Goal | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s",
                (workspace_id, goal_id),
            ).fetchone()
        return self._row_to_goal(row) if row else None

    def get_goals_by_ids(self, workspace_id: str, goal_ids: list[str]) -> dict[str, Goal]:
        if not goal_ids:
            return {}
        unique_ids = list(dict.fromkeys(goal_ids))
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = ANY(%s)",
                (workspace_id, unique_ids),
            ).fetchall()
        return {r["goal_id"]: self._row_to_goal(r) for r in rows}

    def get_goal_by_external_ref(self, workspace_id: str, external_ref: str) -> Goal | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND external_ref = %s LIMIT 1",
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
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s FOR UPDATE",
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
            cur = conn.execute(
                "UPDATE goals SET status = %s, ttl_expires_at = %s, "
                "revision = revision + 1, updated_at = %s "
                "WHERE workspace_id = %s AND goal_id = %s AND revision = %s",
                (
                    GoalStatus.ACTIVE.value,
                    ttl_expires_at,
                    updated_at,
                    workspace_id,
                    goal_id,
                    existing.revision,
                ),
            )
            if cur.rowcount != 1:
                raise RevisionConflictError(goal_id, existing.revision, existing.revision)
            updated = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s",
                (workspace_id, goal_id),
            ).fetchone()
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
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
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s FOR UPDATE",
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
            cur = conn.execute(
                "UPDATE goals SET visibility = %s, acl_principals = %s, "
                "revision = revision + 1, updated_at = %s "
                "WHERE workspace_id = %s AND goal_id = %s AND revision = %s",
                (
                    visibility.value,
                    json.dumps(stored_acls),
                    updated_at,
                    workspace_id,
                    goal_id,
                    existing.revision,
                ),
            )
            if cur.rowcount != 1:
                raise RevisionConflictError(goal_id, existing.revision, existing.revision)
            updated = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s",
                (workspace_id, goal_id),
            ).fetchone()
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
        return self._row_to_goal(updated)

    def _insert_goal_row(self, conn: Any, goal: Goal) -> None:
        conn.execute(
            """
            INSERT INTO goals (
                goal_id, workspace_id, origin_node, title, summary,
                owner_user, owner_agent, domain_tags, visibility,
                acl_principals, status, revision, ttl_expires_at,
                external_ref, created_at, updated_at
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                goal.ttl_expires_at,
                goal.external_ref,
                goal.created_at,
                goal.updated_at,
            ),
        )

    def _insert_artifact_row(self, conn: Any, artifact: Artifact) -> None:
        conn.execute(
            """
            INSERT INTO artifacts (
                artifact_id, goal_id, workspace_id, origin_node, type,
                author_user, author_agent, keywords, structured_body,
                verification_state, confirmed_by, confirmed_at, revision,
                content_digest, created_at, updated_at
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                artifact.confirmed_at,
                artifact.revision,
                artifact.content_digest,
                artifact.created_at,
                artifact.updated_at,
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
        with self._connection() as conn:
            replay = self._check_idempotency(
                conn,
                workspace_id=goal.workspace_id,
                operation="publish_create",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replay is not None:
                g_row = conn.execute(
                    "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s",
                    (goal.workspace_id, replay["goal_id"]),
                ).fetchone()
                a_row = conn.execute(
                    "SELECT * FROM artifacts WHERE workspace_id = %s AND artifact_id = %s",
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
            conn.commit()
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
        with self._connection() as conn:
            replay = self._check_idempotency(
                conn,
                workspace_id=workspace_id,
                operation=f"publish_update:{goal_id}",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replay is not None:
                g_row = conn.execute(
                    "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s",
                    (workspace_id, replay["goal_id"]),
                ).fetchone()
                a_row = conn.execute(
                    "SELECT * FROM artifacts WHERE workspace_id = %s AND artifact_id = %s",
                    (workspace_id, replay["artifact_id"]),
                ).fetchone()
                if g_row and a_row:
                    return self._row_to_goal(g_row), self._row_to_artifact(a_row), True

            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s FOR UPDATE",
                (workspace_id, goal_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Goal '{goal_id}' not found")
            existing = self._row_to_goal(row)
            if existing.status == GoalStatus.CLOSED or (
                existing.status == GoalStatus.CONVERGED and not allow_converged
            ):
                raise ValueError(
                    f"Goal '{goal_id}' is {existing.status.value} and cannot accept new artifacts"
                )
            if existing.revision != expected_revision:
                recent_rows = conn.execute(
                    "SELECT * FROM artifacts WHERE workspace_id = %s AND goal_id = %s "
                    "ORDER BY revision DESC LIMIT 3",
                    (workspace_id, goal_id),
                ).fetchall()
                recent_arts = [self._row_to_artifact(r) for r in recent_rows]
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
            new_summary = summary or existing.summary
            new_tags = (
                list(dict.fromkeys(existing.domain_tags + domain_tags))[:6]
                if domain_tags
                else existing.domain_tags
            )
            new_status = (
                GoalStatus.ACTIVE.value
                if existing.status == GoalStatus.STALE
                else existing.status.value
            )
            cur = conn.execute(
                """
                UPDATE goals
                SET summary = %s, domain_tags = %s, ttl_expires_at = %s,
                    status = %s, revision = revision + 1, updated_at = %s
                WHERE workspace_id = %s AND goal_id = %s AND revision = %s
                """,
                (
                    new_summary,
                    json.dumps(new_tags),
                    ttl_expires_at,
                    new_status,
                    artifact.updated_at,
                    workspace_id,
                    goal_id,
                    expected_revision,
                ),
            )
            if cur.rowcount != 1:
                raise RevisionConflictError(goal_id, expected_revision, existing.revision)

            self._insert_artifact_row(conn, artifact)
            updated = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s",
                (workspace_id, goal_id),
            ).fetchone()
            updated_goal = self._row_to_goal(updated)
            if event is not None:
                ev = event.model_copy(
                    update={"payload": {**event.payload, "goal_revision": updated_goal.revision}}
                )
                self._insert_event_in_tx(conn, ev)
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
            conn.commit()
        return updated_goal, artifact, False

    def list_artifacts(self, workspace_id: str, goal_id: str, limit: int = 100) -> list[Artifact]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = %s "
                "AND goal_id = %s ORDER BY created_at ASC LIMIT %s",
                (workspace_id, goal_id, limit),
            ).fetchall()
        return [self._row_to_artifact(r) for r in rows]

    def get_artifact(self, workspace_id: str, artifact_id: str) -> Artifact | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = %s AND artifact_id = %s",
                (workspace_id, artifact_id),
            ).fetchone()
        return self._row_to_artifact(row) if row else None

    def list_goal_participants(self, workspace_id: str, goal_id: str) -> list[str]:
        with self._connection() as conn:
            goal_row = conn.execute(
                "SELECT owner_user FROM goals WHERE workspace_id = %s AND goal_id = %s",
                (workspace_id, goal_id),
            ).fetchone()
            art_rows = conn.execute(
                "SELECT DISTINCT author_user FROM artifacts "
                "WHERE workspace_id = %s AND goal_id = %s",
                (workspace_id, goal_id),
            ).fetchall()
            crit_rows = conn.execute(
                "SELECT DISTINCT author_user FROM critiques "
                "WHERE workspace_id = %s AND goal_id = %s",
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
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = %s AND artifact_id = %s FOR UPDATE",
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
                    artifact_id,
                    expected_revision,
                    art.revision,
                    {"verification_state": art.verification_state.value},
                )
            cur = conn.execute(
                """
                UPDATE artifacts
                SET verification_state = %s, confirmed_by = %s, confirmed_at = %s,
                    revision = revision + 1, updated_at = %s
                WHERE workspace_id = %s AND artifact_id = %s AND revision = %s
                """,
                (
                    target_state.value,
                    confirmed_by,
                    confirmed_at,
                    confirmed_at,
                    workspace_id,
                    artifact_id,
                    art.revision,
                ),
            )
            if cur.rowcount != 1:
                raise RevisionConflictError(artifact_id, art.revision, art.revision)
            updated = conn.execute(
                "SELECT * FROM artifacts WHERE workspace_id = %s AND artifact_id = %s",
                (workspace_id, artifact_id),
            ).fetchone()
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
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
        with self._connection() as conn:
            replay = self._check_idempotency(
                conn,
                workspace_id=critique.workspace_id,
                operation=f"critique:{critique.artifact_id}",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replay is not None:
                c_row = conn.execute(
                    "SELECT * FROM critiques WHERE workspace_id = %s AND critique_id = %s",
                    (critique.workspace_id, replay["critique_id"]),
                ).fetchone()
                if c_row:
                    stored_old = self._row_to_critique(c_row)
                    return (
                        stored_old,
                        stored_old.status == CritiqueStatus.DISPUTED_NEEDS_HUMAN,
                        True,
                    )

            # Lock parent artifact to serialize round_number sequencing across workers.
            conn.execute(
                "SELECT 1 FROM artifacts WHERE workspace_id = %s AND artifact_id = %s FOR UPDATE",
                (critique.workspace_id, critique.artifact_id),
            ).fetchone()
            row = conn.execute(
                "SELECT COALESCE(MAX(round_number), 0) AS max_r FROM critiques "
                "WHERE workspace_id = %s AND artifact_id = %s",
                (critique.workspace_id, critique.artifact_id),
            ).fetchone()
            round_num = int(row["max_r"]) + 1
            escalated = round_num > max_rounds
            status = CritiqueStatus.DISPUTED_NEEDS_HUMAN if escalated else critique.status
            stored = critique.model_copy(update={"round_number": round_num, "status": status})
            conn.execute(
                """
                INSERT INTO critiques (
                    critique_id, goal_id, artifact_id, workspace_id, author_user,
                    author_agent, kind, round_number, status, evidence_ref,
                    summary, proposed_alternative, acknowledged_by, acknowledged_at, created_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                    stored.acknowledged_at,
                    stored.created_at,
                ),
            )
            if event is not None:
                ev = event.model_copy(
                    update={
                        "event_type": "DISPUTED_NEEDS_HUMAN" if escalated else "CRITIQUE_POSTED",
                        "payload": {
                            **event.payload,
                            "round_number": stored.round_number,
                            "status": stored.status.value,
                        },
                    }
                )
                self._insert_event_in_tx(conn, ev)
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
            conn.commit()
        return stored, escalated, False

    def get_critique(self, workspace_id: str, critique_id: str) -> CritiqueEntry | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM critiques WHERE workspace_id = %s AND critique_id = %s",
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
        with self._connection() as conn:
            cur = conn.execute(
                """
                UPDATE critiques
                SET status = %s, acknowledged_by = %s, acknowledged_at = %s
                WHERE workspace_id = %s AND critique_id = %s
                """,
                (
                    CritiqueStatus.ACKNOWLEDGED.value,
                    acknowledged_by,
                    acknowledged_at,
                    workspace_id,
                    critique_id,
                ),
            )
            if cur.rowcount != 1:
                raise NotFoundError(f"Critique '{critique_id}' not found")
            row = conn.execute(
                "SELECT * FROM critiques WHERE workspace_id = %s AND critique_id = %s",
                (workspace_id, critique_id),
            ).fetchone()
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
        return self._row_to_critique(row)

    def list_critiques(
        self, workspace_id: str, goal_id: str, limit: int = 100
    ) -> list[CritiqueEntry]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM critiques WHERE workspace_id = %s "
                "AND goal_id = %s ORDER BY created_at ASC LIMIT %s",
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
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO human_opinions (
                    opinion_id, goal_id, workspace_id, user_id, opinion,
                    preferred_option, risk_notes, authored_by_human, created_at, updated_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (workspace_id, goal_id, user_id) DO UPDATE SET
                    opinion = EXCLUDED.opinion,
                    preferred_option = EXCLUDED.preferred_option,
                    risk_notes = EXCLUDED.risk_notes,
                    authored_by_human = EXCLUDED.authored_by_human,
                    updated_at = EXCLUDED.updated_at
                """,
                (
                    opinion.opinion_id,
                    opinion.goal_id,
                    opinion.workspace_id,
                    opinion.user_id,
                    opinion.opinion,
                    opinion.preferred_option,
                    opinion.risk_notes,
                    opinion.authored_by_human,
                    opinion.created_at,
                    opinion.updated_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM human_opinions WHERE workspace_id = %s "
                "AND goal_id = %s AND user_id = %s",
                (opinion.workspace_id, opinion.goal_id, opinion.user_id),
            ).fetchone()
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
        return self._row_to_opinion(row)

    def list_human_opinions(
        self, workspace_id: str, goal_id: str, limit: int = 100
    ) -> list[HumanOpinion]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM human_opinions WHERE workspace_id = %s "
                "AND goal_id = %s ORDER BY updated_at DESC LIMIT %s",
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
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s FOR UPDATE",
                (decision.workspace_id, decision.goal_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Goal '{decision.goal_id}' not found")
            existing = self._row_to_goal(row)
            if expected_revision is not None and existing.revision != expected_revision:
                raise RevisionConflictError(
                    decision.goal_id,
                    expected_revision,
                    existing.revision,
                    {"status": existing.status.value, "title": existing.title},
                )
            if decision.status == DecisionStatus.HUMAN_CONFIRMED:
                next_rev = existing.revision + 1
                status_val = new_goal_status.value if new_goal_status else existing.status.value
                cur = conn.execute(
                    "UPDATE goals SET revision = %s, status = %s, updated_at = %s "
                    "WHERE workspace_id = %s AND goal_id = %s AND revision = %s",
                    (
                        next_rev,
                        status_val,
                        decision.created_at,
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
                    status, decision_summary, rationale, accepted_constraints,
                    rejected_options, resolved_questions, goal_revision,
                    created_at, confirmed_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                    stored.created_at,
                    stored.confirmed_at,
                ),
            )
            if event is not None:
                ev = event.model_copy(
                    update={"payload": {**event.payload, "goal_revision": stored.goal_revision}}
                )
                self._insert_event_in_tx(conn, ev)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
        return stored

    def _acknowledge_disputed_in_tx(
        self,
        conn: Any,
        workspace_id: str,
        goal_id: str,
        acknowledged_by: str,
        acknowledged_at: datetime,
    ) -> None:
        conn.execute(
            "UPDATE critiques SET status = %s, acknowledged_by = %s, acknowledged_at = %s "
            "WHERE workspace_id = %s AND goal_id = %s AND status = %s",
            (
                CritiqueStatus.ACKNOWLEDGED.value,
                acknowledged_by,
                acknowledged_at,
                workspace_id,
                goal_id,
                CritiqueStatus.DISPUTED_NEEDS_HUMAN.value,
            ),
        )

    def get_decision(self, workspace_id: str, decision_id: str) -> HumanDecision | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM human_decisions WHERE workspace_id = %s AND decision_id = %s",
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
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM human_decisions WHERE workspace_id = %s "
                "AND decision_id = %s FOR UPDATE",
                (workspace_id, decision_id),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Decision '{decision_id}' not found")
            dec = self._row_to_decision(row)
            if dec.status != DecisionStatus.PENDING_HUMAN:
                raise ValueError(f"Decision '{decision_id}' is already {dec.status.value}")

            goal_row = conn.execute(
                "SELECT * FROM goals WHERE workspace_id = %s AND goal_id = %s FOR UPDATE",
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
                    "UPDATE goals SET revision = %s, status = %s, updated_at = %s "
                    "WHERE workspace_id = %s AND goal_id = %s AND revision = %s",
                    (
                        stored_rev,
                        next_goal_status,
                        confirmed_at,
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
                "UPDATE human_decisions SET decided_by = %s, status = %s, "
                "goal_revision = %s, confirmed_at = %s "
                "WHERE workspace_id = %s AND decision_id = %s",
                (decided_by, status.value, stored_rev, confirmed_at, workspace_id, decision_id),
            )
            updated = conn.execute(
                "SELECT * FROM human_decisions WHERE workspace_id = %s AND decision_id = %s",
                (workspace_id, decision_id),
            ).fetchone()
            if event is not None:
                ev = event.model_copy(
                    update={"payload": {**event.payload, "goal_revision": stored_rev}}
                )
                self._insert_event_in_tx(conn, ev)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
        return self._row_to_decision(updated)

    def list_decisions(
        self,
        workspace_id: str,
        goal_id: str,
        since_revision: int = 0,
        *,
        include_pending: bool = False,
        limit: int = 100,
    ) -> list[HumanDecision]:
        with self._connection() as conn:
            if include_pending:
                rows = conn.execute(
                    "SELECT * FROM human_decisions WHERE workspace_id = %s AND goal_id = %s "
                    "AND goal_revision >= %s AND status != %s ORDER BY created_at ASC LIMIT %s",
                    (
                        workspace_id,
                        goal_id,
                        since_revision,
                        DecisionStatus.REJECTED.value,
                        limit,
                    ),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM human_decisions WHERE workspace_id = %s AND goal_id = %s "
                    "AND goal_revision > %s AND status = %s ORDER BY goal_revision ASC LIMIT %s",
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
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO clarification_grants (
                    grant_id, goal_id, artifact_id, workspace_id, requester_user,
                    requester_agent, granter_user, question, reason, scope,
                    status, response_extract, expires_at, created_at, resolved_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                    grant.expires_at,
                    grant.created_at,
                    grant.resolved_at,
                ),
            )
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
        return grant

    def get_grant(self, workspace_id: str, grant_id: str) -> ClarificationGrant | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM clarification_grants WHERE workspace_id = %s AND grant_id = %s",
                (workspace_id, grant_id),
            ).fetchone()
        return self._row_to_grant(row) if row else None

    def find_latest_grant(
        self, workspace_id: str, artifact_id: str, requester_user: str
    ) -> ClarificationGrant | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM clarification_grants
                WHERE workspace_id = %s AND artifact_id = %s AND requester_user = %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (workspace_id, artifact_id, requester_user),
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
        clauses = ["workspace_id = %s"]
        params: list[Any] = [workspace_id]
        if goal_id:
            clauses.append("goal_id = %s")
            params.append(goal_id)
        if granter_user:
            clauses.append("granter_user = %s")
            params.append(granter_user)
        if participant_user:
            clauses.append("(granter_user = %s OR requester_user = %s)")
            params.extend([participant_user, participant_user])
        if status:
            clauses.append("status = %s")
            params.append(status.value)
        params.append(limit)
        sql = (
            "SELECT * FROM clarification_grants WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at DESC LIMIT %s"
        )
        with self._connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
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
        with self._connection() as conn:
            cur = conn.execute(
                """
                UPDATE clarification_grants
                SET status = %s, response_extract = %s, resolved_at = %s
                WHERE workspace_id = %s AND grant_id = %s AND status = %s
                """,
                (
                    status.value,
                    response_extract,
                    resolved_at,
                    workspace_id,
                    grant_id,
                    GrantStatus.PENDING_CONSENT.value,
                ),
            )
            if cur.rowcount != 1:
                existing = conn.execute(
                    "SELECT status FROM clarification_grants "
                    "WHERE workspace_id = %s AND grant_id = %s",
                    (workspace_id, grant_id),
                ).fetchone()
                if not existing:
                    raise NotFoundError(f"Grant '{grant_id}' not found")
                raise ValueError(f"Grant '{grant_id}' is already {existing['status']}")
            row = conn.execute(
                "SELECT * FROM clarification_grants WHERE workspace_id = %s AND grant_id = %s",
                (workspace_id, grant_id),
            ).fetchone()
            if event is not None:
                self._insert_event_in_tx(conn, event)
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
        return self._row_to_grant(row)

    def consume_grant(
        self,
        workspace_id: str,
        grant_id: str,
        now: datetime,
        *,
        audit: AuditRecord | None = None,
    ) -> ClarificationGrant | None:
        now_utc = ensure_utc(now)
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM clarification_grants "
                "WHERE workspace_id = %s AND grant_id = %s AND status = %s AND expires_at > %s "
                "FOR UPDATE",
                (workspace_id, grant_id, GrantStatus.APPROVED.value, now_utc),
            ).fetchone()
            if not row:
                return None
            grant = self._row_to_grant(row)
            cur = conn.execute(
                "UPDATE clarification_grants SET status = %s, response_extract = NULL "
                "WHERE workspace_id = %s AND grant_id = %s AND status = %s AND expires_at > %s",
                (
                    GrantStatus.CONSUMED.value,
                    workspace_id,
                    grant_id,
                    GrantStatus.APPROVED.value,
                    now_utc,
                ),
            )
            if cur.rowcount != 1:
                return None
            if audit is not None:
                self._insert_audit_in_tx(conn, audit)
            conn.commit()
            return grant.model_copy(update={"status": GrantStatus.CONSUMED})

    def append_event(self, event: OutboxEvent) -> OutboxEvent:
        with self._connection() as conn:
            self._insert_event_in_tx(conn, event)
            conn.commit()
        return event

    def list_events(
        self,
        workspace_id: str,
        target_user: str | None = None,
        undelivered_only: bool = False,
        limit: int = 50,
    ) -> list[OutboxEvent]:
        clauses = ["workspace_id = %s"]
        params: list[Any] = [workspace_id]
        if undelivered_only:
            clauses.append("delivered = FALSE")
        if target_user:
            clauses.append("(target_users @> %s::jsonb OR target_users @> '[\"*\"]'::jsonb)")
            params.append(json.dumps([target_user]))
        params.append(max(1, min(limit, 100)))
        sql = (
            "SELECT * FROM outbox_events WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at DESC LIMIT %s"
        )
        with self._connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_event(r) for r in rows]

    def mark_event_delivered(
        self, event_id: str, delivered: bool, error: str | None = None
    ) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                UPDATE outbox_events
                SET delivered = %s, delivery_attempts = delivery_attempts + 1,
                    webhook_status = %s, last_error = %s
                WHERE event_id = %s
                """,
                (
                    delivered,
                    OutboxStatus.DELIVERED.value if delivered else OutboxStatus.PENDING.value,
                    error,
                    event_id,
                ),
            )
            conn.commit()

    def claim_pending_events(
        self,
        workspace_id: str,
        worker_id: str,
        now: datetime,
        lease_seconds: int = 30,
        limit: int = 25,
    ) -> list[OutboxEvent]:
        now_utc = ensure_utc(now)
        lease_until = now_utc + timedelta(seconds=lease_seconds)
        with self._connection() as conn:
            rows = conn.execute(
                """
                UPDATE outbox_events
                SET claimed_by = %s, claimed_until = %s
                WHERE event_id IN (
                    SELECT event_id FROM outbox_events
                    WHERE workspace_id = %s
                      AND webhook_status = %s
                      AND (next_attempt_at IS NULL OR next_attempt_at <= %s)
                      AND (claimed_until IS NULL OR claimed_until <= %s)
                    ORDER BY created_at ASC
                    LIMIT %s
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING *
                """,
                (
                    worker_id,
                    lease_until,
                    workspace_id,
                    OutboxStatus.PENDING.value,
                    now_utc,
                    now_utc,
                    limit,
                ),
            ).fetchall()
            conn.commit()
        return [self._row_to_event(r) for r in rows]

    def record_webhook_delivery_attempt(
        self,
        event_id: str,
        worker_id: str,
        status: OutboxStatus,
        next_attempt_at: datetime | None,
        error: str | None = None,
    ) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                UPDATE outbox_events
                SET webhook_status = %s,
                    delivery_attempts = delivery_attempts + 1,
                    next_attempt_at = %s,
                    claimed_by = NULL,
                    claimed_until = NULL,
                    last_error = %s
                WHERE event_id = %s AND (claimed_by = %s OR claimed_by IS NULL)
                """,
                (status.value, next_attempt_at, error, event_id, worker_id),
            )
            conn.commit()

    def is_target_delivered(self, event_id: str, target_url: str) -> bool:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM webhook_deliveries WHERE event_id = %s AND target_url = %s",
                (event_id, target_url),
            ).fetchone()
        return row is not None

    def mark_target_delivered(self, event_id: str, target_url: str, delivered_at: datetime) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO webhook_deliveries (event_id, target_url, delivered_at)
                VALUES (%s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (event_id, target_url, delivered_at),
            )
            conn.commit()

    def get_outbox_stats(self, workspace_id: str) -> dict[str, int]:
        counts = {s.value: 0 for s in OutboxStatus}
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT webhook_status, COUNT(*) AS cnt
                FROM outbox_events
                WHERE workspace_id = %s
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
        with self._connection() as conn:
            self._insert_audit_in_tx(conn, record)
            conn.commit()

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditRecord]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE workspace_id = %s "
                "ORDER BY created_at DESC LIMIT %s",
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
                details=dict(r["details"]),
                created_at=ensure_utc(r["created_at"]),
            )
            for r in rows
        ]

    def register_replay_nonce(
        self, namespace: str, nonce_key: str, expires_at: datetime, now: datetime
    ) -> bool:
        with self._connection() as conn:
            conn.execute("DELETE FROM replay_nonces WHERE expires_at <= %s", (now,))
            cur = conn.execute(
                """
                INSERT INTO replay_nonces (namespace, nonce_key, expires_at)
                VALUES (%s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (namespace, nonce_key, expires_at),
            )
            conn.commit()
            return int(cur.rowcount or 0) == 1

    def put_oauth_record(
        self,
        namespace: str,
        record_key: str,
        payload: dict[str, Any],
        expires_at: datetime | None = None,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":"), default=str)
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO oauth_records (namespace, record_key, payload_json, expires_at)
                VALUES (%s, %s, %s::jsonb, %s)
                ON CONFLICT (namespace, record_key) DO UPDATE SET
                    payload_json = EXCLUDED.payload_json,
                    expires_at = EXCLUDED.expires_at
                """,
                (namespace, record_key, raw, expires_at),
            )
            conn.commit()

    def _decode_oauth_row(
        self, row: dict[str, Any] | None, now: datetime | None
    ) -> dict[str, Any] | None:
        if row is None:
            return None
        exp = row.get("expires_at")
        if now is not None and exp is not None and ensure_utc(exp) <= ensure_utc(now):
            return None
        raw_payload = row.get("payload_json")
        loaded: Any = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
        return dict(loaded) if isinstance(loaded, dict) else None

    def get_oauth_record(
        self,
        namespace: str,
        record_key: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT payload_json, expires_at
                FROM oauth_records
                WHERE namespace = %s AND record_key = %s
                """,
                (namespace, record_key),
            ).fetchone()
        return self._decode_oauth_row(row, now)

    def consume_oauth_record(
        self,
        namespace: str,
        record_key: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                DELETE FROM oauth_records
                WHERE namespace = %s AND record_key = %s
                RETURNING payload_json, expires_at
                """,
                (namespace, record_key),
            ).fetchone()
            conn.commit()
        return self._decode_oauth_row(row, now)

    def list_oauth_records(
        self,
        namespace: str,
        now: datetime | None = None,
        limit: int = 100,
    ) -> list[tuple[str, dict[str, Any], datetime | None]]:
        bounded = max(1, min(limit, 500))
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT record_key, payload_json, expires_at
                FROM oauth_records
                WHERE namespace = %s
                ORDER BY record_key ASC
                LIMIT %s
                """,
                (namespace, bounded),
            ).fetchall()
        out: list[tuple[str, dict[str, Any], datetime | None]] = []
        for row in rows:
            decoded = self._decode_oauth_row(row, now)
            if decoded is not None:
                exp = row.get("expires_at")
                out.append(
                    (
                        str(row["record_key"]),
                        decoded,
                        ensure_utc(exp) if exp is not None else None,
                    )
                )
        return out

    def purge_retention(
        self,
        now: datetime,
        *,
        event_retention_days: int = 14,
        audit_retention_days: int = 90,
    ) -> int:
        ev_cutoff = now - timedelta(days=event_retention_days)
        aud_cutoff = now - timedelta(days=audit_retention_days)
        with self._connection() as conn:
            cur1 = conn.execute(
                "DELETE FROM outbox_events WHERE webhook_status = ANY(%s) AND created_at <= %s",
                ([OutboxStatus.DELIVERED.value, OutboxStatus.DEAD_LETTER.value], ev_cutoff),
            )
            cur2 = conn.execute("DELETE FROM audit_logs WHERE created_at <= %s", (aud_cutoff,))
            cur3 = conn.execute("DELETE FROM replay_nonces WHERE expires_at <= %s", (now,))
            cur4 = conn.execute(
                "UPDATE clarification_grants SET status = %s "
                "WHERE status = %s AND expires_at <= %s",
                (GrantStatus.EXPIRED.value, GrantStatus.PENDING_CONSENT.value, now),
            )
            cur5 = conn.execute(
                "DELETE FROM oauth_records WHERE expires_at IS NOT NULL AND expires_at <= %s",
                (now,),
            )
            conn.commit()
            return int(
                (cur1.rowcount or 0)
                + (cur2.rowcount or 0)
                + (cur3.rowcount or 0)
                + (cur4.rowcount or 0)
                + (cur5.rowcount or 0)
            )
