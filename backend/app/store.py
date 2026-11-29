"""SQLite persistence layer for ChangePilot rollout snapshots, locking, and state machine."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator
import uuid

from app.config import mask_data_secrets, mask_text_secrets
from app.security import AuthorizationError, Principal

ALLOWED_ROLLOUT_STATUSES = (
    "SNAPSHOT_CAPTURED",
    "APPLYING",
    "APPLY_UNCERTAIN",
    "ACTIVE",
    "ROLLBACK_PENDING",
    "ROLLING_BACK",
    "ROLLBACK_FAILED",
    "ROLLBACK_UNCERTAIN",
    "ROLLED_BACK",
    "FAILED",
)
ACTIVE_ROLLOUT_STATUSES = (
    "SNAPSHOT_CAPTURED",
    "APPLYING",
    "APPLY_UNCERTAIN",
    "ACTIVE",
    "ROLLBACK_PENDING",
    "ROLLING_BACK",
    "ROLLBACK_FAILED",
    "ROLLBACK_UNCERTAIN",
)
TERMINAL_ROLLOUT_STATUSES = ("ROLLED_BACK", "FAILED")

ALLOWED_REQUEST_STATUSES = (
    "PENDING_APPROVAL",
    "APPROVED",
    "REJECTED",
    "APPLIED",
    "ROLLED_BACK",
    "FAILED",
    "UNCERTAIN",
)
OPEN_REQUEST_STATUSES = ("PENDING_APPROVAL", "APPROVED")
ALLOWED_APPROVAL_DECISIONS = ("APPROVED", "REJECTED")

ALLOWED_STATUS_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "SNAPSHOT_CAPTURED": ("APPLYING", "FAILED"),
    "APPLYING": ("ACTIVE", "APPLY_UNCERTAIN", "FAILED"),
    "APPLY_UNCERTAIN": ("ACTIVE", "FAILED", "ROLLBACK_PENDING", "ROLLBACK_FAILED", "ROLLED_BACK"),
    "ACTIVE": ("ROLLING_BACK", "ROLLBACK_PENDING"),
    "ROLLBACK_PENDING": ("ROLLING_BACK", "ROLLBACK_FAILED", "ROLLBACK_UNCERTAIN", "ACTIVE"),
    "ROLLING_BACK": ("ROLLED_BACK", "ROLLBACK_FAILED", "ROLLBACK_UNCERTAIN", "ACTIVE"),
    "ROLLBACK_FAILED": ("ROLLING_BACK", "ROLLBACK_PENDING", "ROLLBACK_UNCERTAIN", "ROLLED_BACK", "ACTIVE"),
    "ROLLBACK_UNCERTAIN": ("ROLLED_BACK", "ROLLBACK_FAILED", "ACTIVE", "ROLLING_BACK"),
    # Management state can be restored before the independent Flags API check finishes.
    # If edge verification fails, keep the rollout unresolved and recoverable.
    "ROLLED_BACK": ("ROLLBACK_UNCERTAIN",),
    "FAILED": (),
}

_FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "flagsmith_management_api_key",
        "flagsmith_environment_key",
        "flagsmith_environment_api_key",
        "operator_token",
        "x-operator-token",
        "authorization",
        "x-environment-key",
    }
)

_DEFAULT_SECRET_ENV_VARS = (
    "FLAGSMITH_MANAGEMENT_API_KEY",
    "FLAGSMITH_ENVIRONMENT_KEY",
    "FLAGSMITH_ENVIRONMENT_API_KEY",
    "CHANGEPILOT_OPERATOR_TOKEN",
)


class SnapshotStoreError(RuntimeError):
    """Base error raised by the SQLite snapshot store."""


class DuplicateSnapshotError(SnapshotStoreError):
    """Raised when attempting to overwrite an existing or active rollout snapshot."""


class RolloutStateError(SnapshotStoreError):
    """Raised when a rollout state transition is invalid or the rollout does not exist."""


class InvalidStateTransitionError(RolloutStateError):
    """Raised when a state transition violates the SnapshotStore state machine."""


class RequestNotFoundError(SnapshotStoreError):
    """Raised when a requested change request ID does not exist."""


class DuplicateRequestError(SnapshotStoreError):
    """Raised when a duplicate open/idempotent change request is submitted."""


class ApprovalConflictError(SnapshotStoreError):
    """Raised when an approval/rejection conflicts with existing request state or decision."""


class SelfApprovalError(SnapshotStoreError):
    """Raised when a requester attempts to approve their own request under strict policy."""


class ControlTenantMismatchError(SnapshotStoreError):
    """Raised when a caller supplies a control_tenant_id that conflicts with the persisted rollout value."""


class LegacyControlTenantError(SnapshotStoreError):
    """Raised when a rollout record lacks a persisted control_tenant_id and requires manual intervention."""


_UNSET: Any = object()


@dataclass(frozen=True)
class SnapshotRecord:
    """Persisted pre-change snapshot record for a customer-specific rollout."""

    rollout_id: str
    project_id: int
    environment_id: int
    feature_id: int
    tenant_id: str
    previous_version_uuid: str
    previous_feature_states: list[dict[str, Any]]
    previous_segment_override: dict[str, Any] | None
    segment_ownership: dict[str, Any]
    requested_expiry_at: str | None
    created_at: str
    status: str
    applied_version_uuid: str | None = None
    rollback_version_uuid: str | None = None
    target_segment_id: int | None = None
    last_error: str | None = None
    updated_at: str | None = None
    operation_phase: str | None = None
    rollback_attempts: int = 0
    last_reconciled_at: str | None = None
    control_tenant_id: str | None = None
    applied_at: str | None = None


@dataclass(frozen=True)
class ChangeRequestRecord:
    """Persisted change request record awaiting approval or linked to a rollout."""

    request_id: str
    project_id: int
    environment_id: int
    feature_id: int
    feature_name: str
    tenant_id: str
    desired_enabled: bool
    requested_expiry_at: str | None
    reason: str
    requester_id: str
    status: str
    rollout_id: str | None = None
    idempotency_key: str | None = None
    preview_summary: dict[str, Any] | None = None
    previewed_at: str | None = None
    created_at: str = ""
    updated_at: str = ""
    requested_duration_seconds: int | None = None
    applied_at: str | None = None
    actor_type: str | None = None
    actor_key: str | None = None
    actor_subject: str | None = None
    actor_issuer: str | None = None
    actor_roles: tuple[str, ...] = ()
    identity_verified: bool = False
    authentication_method: str | None = None


@dataclass(frozen=True)
class ApprovalDecisionRecord:
    """Persisted approval or rejection decision bound 1:1 to a change request."""

    decision_id: str
    request_id: str
    decision: str
    approver_id: str
    reason: str
    decided_at: str
    policy_self_approval_allowed: bool = False
    actor_type: str | None = None
    actor_key: str | None = None
    actor_subject: str | None = None
    actor_issuer: str | None = None
    actor_roles: tuple[str, ...] = ()
    identity_verified: bool = False
    authentication_method: str | None = None


@dataclass(frozen=True)
class AuditEventRecord:
    """Append-only sanitized audit log event."""

    event_id: str
    event_type: str
    request_id: str | None
    rollout_id: str | None
    tenant_id: str | None
    feature_id: int | None
    actor_id: str | None
    outcome: str
    details: dict[str, Any]
    created_at: str
    actor_type: str | None = None
    actor_key: str | None = None
    actor_subject: str | None = None
    actor_issuer: str | None = None
    actor_roles: tuple[str, ...] = ()
    identity_verified: bool = False
    authentication_method: str | None = None
    trigger_source: str | None = None


@dataclass(frozen=True)
class WorkerRolloutStateRecord:
    """Persistent retry, lease, and manual-intervention metadata for expiry worker operations."""

    rollout_id: str
    expiry_detected_at: str | None = None
    retry_count: int = 0
    next_retry_at: str | None = None
    manual_intervention_required: bool = False
    manual_intervention_reason: str | None = None
    last_worker_error: str | None = None
    last_attempt_at: str | None = None
    processing_owner: str | None = None
    lease_expires_at: str | None = None
    updated_at: str = ""


def _parse_utc_datetime(raw: str | None) -> datetime | None:
    if raw is None or not raw.strip():
        return None
    dt = datetime.fromisoformat(raw.strip())
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _assert_no_credentials(data: Any, path: str = "root") -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            key_lower = str(key).strip().lower()
            if key_lower in _FORBIDDEN_CREDENTIAL_KEYS:
                raise ValueError(f"Refusing to persist forbidden credential field '{key}' at {path}.")
            _assert_no_credentials(value, f"{path}.{key}")
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            _assert_no_credentials(item, f"{path}[{idx}]")
    elif isinstance(data, str):
        if data.startswith("ser.") or "Api-Key " in data:
            raise ValueError(f"Refusing to persist credential-like string at {path}.")


def _validate_record(record: SnapshotRecord) -> None:
    if not record.rollout_id.strip():
        raise ValueError("rollout_id must be non-empty")
    if record.project_id <= 0 or record.environment_id <= 0 or record.feature_id <= 0:
        raise ValueError("project_id, environment_id, and feature_id must be positive integers")
    if not record.tenant_id.strip():
        raise ValueError("tenant_id must be non-empty")
    if not record.previous_version_uuid.strip():
        raise ValueError("previous_version_uuid must be non-empty")
    if record.status not in ALLOWED_ROLLOUT_STATUSES:
        raise ValueError(f"Invalid rollout status: {record.status!r}")
    if record.rollback_attempts < 0:
        raise ValueError("rollback_attempts must be non-negative")
    _assert_no_credentials(record.previous_feature_states, "previous_feature_states")
    _assert_no_credentials(record.previous_segment_override, "previous_segment_override")
    _assert_no_credentials(record.segment_ownership, "segment_ownership")
    if record.control_tenant_id is not None:
        clean_ctrl = record.control_tenant_id.strip()
        if not clean_ctrl:
            raise ValueError("control_tenant_id must be non-empty when provided")
        if clean_ctrl == record.tenant_id.strip():
            raise ValueError("control_tenant_id must be distinct from tenant_id")
        _assert_no_credentials(clean_ctrl, "control_tenant_id")
    if record.last_error is not None:
        _assert_no_credentials(record.last_error, "last_error")


def _table_ddl(table_name: str = "rollout_snapshots") -> str:
    status_list = ", ".join(f"'{s}'" for s in ALLOWED_ROLLOUT_STATUSES)
    return f"""
        CREATE TABLE IF NOT EXISTS {table_name} (
            rollout_id TEXT PRIMARY KEY CHECK (length(trim(rollout_id)) > 0),
            project_id INTEGER NOT NULL CHECK (project_id > 0),
            environment_id INTEGER NOT NULL CHECK (environment_id > 0),
            feature_id INTEGER NOT NULL CHECK (feature_id > 0),
            tenant_id TEXT NOT NULL CHECK (length(trim(tenant_id)) > 0),
            previous_version_uuid TEXT NOT NULL CHECK (length(trim(previous_version_uuid)) > 0),
            previous_feature_states_json TEXT NOT NULL,
            previous_segment_override_json TEXT,
            segment_ownership_json TEXT NOT NULL,
            requested_expiry_at TEXT,
            created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
            status TEXT NOT NULL CHECK (status IN ({status_list})),
            applied_version_uuid TEXT,
            rollback_version_uuid TEXT,
            target_segment_id INTEGER,
            last_error TEXT,
            updated_at TEXT,
            operation_phase TEXT,
            rollback_attempts INTEGER NOT NULL DEFAULT 0 CHECK (rollback_attempts >= 0),
            last_reconciled_at TEXT,
            control_tenant_id TEXT,
            applied_at TEXT
        )
    """


class SnapshotStore:
    """Transactional SQLite persistence for snapshots, durable locking, and state transitions."""

    def __init__(self, db_path: str | Path, secrets: Iterable[str] = ()) -> None:
        self._db_path = str(db_path)
        initial_secrets = {s for s in secrets if s}
        if not initial_secrets:
            for env_name in _DEFAULT_SECRET_ENV_VARS:
                env_val = os.environ.get(env_name, "").strip()
                if env_val:
                    initial_secrets.add(env_val)
        self._secrets = tuple(sorted(initial_secrets, key=len, reverse=True))
        self._is_memory = self._db_path == ":memory:"
        self._memory_conn: sqlite3.Connection | None = None
        if not self._is_memory:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def register_secrets(self, secrets: Iterable[str]) -> None:
        """Merge additional runtime secret strings for persistence masking."""
        merged = {s for s in self._secrets if s}
        merged.update(s for s in secrets if s)
        self._secrets = tuple(sorted(merged, key=len, reverse=True))

    def close(self) -> None:
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row
                self._memory_conn.execute("PRAGMA foreign_keys = ON;")
            yield self._memory_conn
            return

        conn = sqlite3.connect(self._db_path, isolation_level=None, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        active_list = ", ".join(f"'{s}'" for s in ACTIVE_ROLLOUT_STATUSES)
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing_table = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'rollout_snapshots'"
                ).fetchone()

                if existing_table is None:
                    conn.execute(_table_ddl("rollout_snapshots"))
                else:
                    existing_sql = str(existing_table["sql"] or "")
                    existing_columns = {
                        str(row["name"])
                        for row in conn.execute("PRAGMA table_info(rollout_snapshots)").fetchall()
                    }
                    required_columns = {
                        "applied_version_uuid",
                        "rollback_version_uuid",
                        "target_segment_id",
                        "last_error",
                        "updated_at",
                        "operation_phase",
                        "rollback_attempts",
                        "last_reconciled_at",
                    }
                    statuses_missing = any(status not in existing_sql for status in ALLOWED_ROLLOUT_STATUSES)
                    columns_missing = not required_columns.issubset(existing_columns)

                    if statuses_missing or columns_missing:
                        self._rebuild_table_preserving_rows(conn, existing_columns)
                    else:
                        if "control_tenant_id" not in existing_columns:
                            conn.execute("ALTER TABLE rollout_snapshots ADD COLUMN control_tenant_id TEXT")
                        if "applied_at" not in existing_columns:
                            conn.execute("ALTER TABLE rollout_snapshots ADD COLUMN applied_at TEXT")

                # Recreate active-target unique index if missing or outdated
                expected_index_sql = (
                    "CREATE UNIQUE INDEX idx_rollout_snapshots_active_target "
                    "ON rollout_snapshots (project_id, environment_id, feature_id, tenant_id) "
                    f"WHERE status IN ({active_list})"
                )
                existing_idx = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_rollout_snapshots_active_target'"
                ).fetchone()
                if existing_idx is None or any(
                    status not in str(existing_idx["sql"] or "") for status in ACTIVE_ROLLOUT_STATUSES
                ):
                    conn.execute("DROP INDEX IF EXISTS idx_rollout_snapshots_active_target")
                    conn.execute(expected_index_sql)

                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_rollout_snapshots_tenant_created
                    ON rollout_snapshots (tenant_id, created_at DESC)
                    """
                )
                conn.execute("DROP TRIGGER IF EXISTS trg_rollout_snapshots_immutable_fields")
                conn.execute(
                    """
                    CREATE TRIGGER trg_rollout_snapshots_immutable_fields
                    BEFORE UPDATE ON rollout_snapshots
                    FOR EACH ROW
                    WHEN
                        NEW.rollout_id != OLD.rollout_id
                        OR NEW.project_id != OLD.project_id
                        OR NEW.environment_id != OLD.environment_id
                        OR NEW.feature_id != OLD.feature_id
                        OR NEW.tenant_id != OLD.tenant_id
                        OR COALESCE(NEW.control_tenant_id, '') != COALESCE(OLD.control_tenant_id, '')
                        OR (OLD.control_tenant_id IS NULL) != (NEW.control_tenant_id IS NULL)
                        OR NEW.previous_version_uuid != OLD.previous_version_uuid
                        OR NEW.previous_feature_states_json != OLD.previous_feature_states_json
                        OR COALESCE(NEW.previous_segment_override_json, '') != COALESCE(OLD.previous_segment_override_json, '')
                        OR (OLD.previous_segment_override_json IS NULL) != (NEW.previous_segment_override_json IS NULL)
                        OR (
                            (
                                COALESCE(NEW.requested_expiry_at, '') != COALESCE(OLD.requested_expiry_at, '')
                                OR (OLD.requested_expiry_at IS NULL) != (NEW.requested_expiry_at IS NULL)
                            )
                            AND NOT (
                                OLD.requested_expiry_at IS NULL
                                AND NEW.requested_expiry_at IS NOT NULL
                                AND OLD.status = 'ACTIVE'
                                AND NEW.status = 'ACTIVE'
                            )
                        )
                        OR (
                            (
                                COALESCE(NEW.applied_at, '') != COALESCE(OLD.applied_at, '')
                                OR (OLD.applied_at IS NULL) != (NEW.applied_at IS NULL)
                            )
                            AND NOT (
                                OLD.applied_at IS NULL
                                AND NEW.applied_at IS NOT NULL
                                AND OLD.status = 'ACTIVE'
                                AND NEW.status = 'ACTIVE'
                            )
                        )
                        OR NEW.created_at != OLD.created_at
                    BEGIN
                        SELECT RAISE(ABORT, 'Immutable snapshot fields cannot be modified');
                    END;
                    """
                )
                self._init_stage3_tables(conn)
                self._init_stage4_tables(conn)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def _rebuild_table_preserving_rows(
        self, conn: sqlite3.Connection, existing_columns: set[str]
    ) -> None:
        conn.execute("DROP TABLE IF EXISTS rollout_snapshots__migrating")
        conn.execute(_table_ddl("rollout_snapshots__migrating"))

        def col_expr(name: str, default_sql: str = "NULL") -> str:
            return name if name in existing_columns else default_sql

        conn.execute(
            f"""
            INSERT INTO rollout_snapshots__migrating (
                rollout_id,
                project_id,
                environment_id,
                feature_id,
                tenant_id,
                previous_version_uuid,
                previous_feature_states_json,
                previous_segment_override_json,
                segment_ownership_json,
                requested_expiry_at,
                created_at,
                status,
                applied_version_uuid,
                rollback_version_uuid,
                target_segment_id,
                last_error,
                updated_at,
                operation_phase,
                rollback_attempts,
                last_reconciled_at,
                control_tenant_id,
                applied_at
            )
            SELECT
                rollout_id,
                project_id,
                environment_id,
                feature_id,
                tenant_id,
                previous_version_uuid,
                previous_feature_states_json,
                previous_segment_override_json,
                segment_ownership_json,
                requested_expiry_at,
                created_at,
                status,
                {col_expr('applied_version_uuid')},
                {col_expr('rollback_version_uuid')},
                {col_expr('target_segment_id')},
                {col_expr('last_error')},
                {col_expr('updated_at')},
                {col_expr('operation_phase')},
                {col_expr('rollback_attempts', '0')},
                {col_expr('last_reconciled_at')},
                {col_expr('control_tenant_id')},
                {col_expr('applied_at')}
            FROM rollout_snapshots
            """
        )
        conn.execute("DROP TABLE rollout_snapshots")
        conn.execute("ALTER TABLE rollout_snapshots__migrating RENAME TO rollout_snapshots")

    def save_snapshot(self, record: SnapshotRecord) -> SnapshotRecord:
        """Persist a new pre-change snapshot; refuses to overwrite existing or active duplicates."""
        _validate_record(record)
        states_json = json.dumps(record.previous_feature_states, sort_keys=True)
        override_json = (
            json.dumps(record.previous_segment_override, sort_keys=True)
            if record.previous_segment_override is not None
            else None
        )
        ownership_json = json.dumps(record.segment_ownership, sort_keys=True)

        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO rollout_snapshots (
                        rollout_id,
                        project_id,
                        environment_id,
                        feature_id,
                        tenant_id,
                        previous_version_uuid,
                        previous_feature_states_json,
                        previous_segment_override_json,
                        segment_ownership_json,
                        requested_expiry_at,
                        created_at,
                        status,
                        applied_version_uuid,
                        rollback_version_uuid,
                        target_segment_id,
                        last_error,
                        updated_at,
                        operation_phase,
                        rollback_attempts,
                        last_reconciled_at,
                        control_tenant_id,
                        applied_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.rollout_id,
                        record.project_id,
                        record.environment_id,
                        record.feature_id,
                        record.tenant_id,
                        record.previous_version_uuid,
                        states_json,
                        override_json,
                        ownership_json,
                        record.requested_expiry_at,
                        record.created_at,
                        record.status,
                        record.applied_version_uuid,
                        record.rollback_version_uuid,
                        record.target_segment_id,
                        record.last_error,
                        record.updated_at,
                        record.operation_phase,
                        record.rollback_attempts,
                        record.last_reconciled_at,
                        record.control_tenant_id.strip() if record.control_tenant_id is not None else None,
                        record.applied_at,
                    ),
                )
                conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise DuplicateSnapshotError(
                    f"Snapshot already exists or an active rollout is already recorded for "
                    f"rollout_id={record.rollout_id!r}, project_id={record.project_id}, "
                    f"environment_id={record.environment_id}, feature_id={record.feature_id}, "
                    f"tenant_id={record.tenant_id!r}."
                ) from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise

        return copy.deepcopy(record)

    def get_snapshot(self, rollout_id: str, *, tenant_id: str | None = None) -> SnapshotRecord | None:
        """Retrieve a snapshot by rollout_id, or None if not found."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM rollout_snapshots WHERE rollout_id = ? AND (? IS NULL OR tenant_id = ?)",
                (rollout_id, tenant_id, tenant_id),
            ).fetchone()
        return _row_to_record(row) if row is not None else None

    def get_active_snapshot_for_tenant(
        self,
        project_id: int,
        environment_id: int,
        feature_id: int,
        tenant_id: str,
    ) -> SnapshotRecord | None:
        """Return any active snapshot for the given target scope, if one exists."""
        placeholders = ", ".join("?" for _ in ACTIVE_ROLLOUT_STATUSES)
        with self._connection() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM rollout_snapshots
                WHERE project_id = ?
                  AND environment_id = ?
                  AND feature_id = ?
                  AND tenant_id = ?
                  AND status IN ({placeholders})
                """,
                (project_id, environment_id, feature_id, tenant_id, *ACTIVE_ROLLOUT_STATUSES),
            ).fetchone()
        return _row_to_record(row) if row is not None else None

    def list_snapshots(
        self,
        tenant_id: str | None = None,
        status: str | None = None,
    ) -> list[SnapshotRecord]:
        """List stored snapshots ordered newest first."""
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM rollout_snapshots {where_sql} ORDER BY created_at DESC",
                tuple(params),
            ).fetchall()
        return [_row_to_record(row) for row in rows]

    def update_rollout_state(
        self,
        rollout_id: str,
        *,
        status: str | None = None,
        expected_statuses: tuple[str, ...] | None = None,
        applied_version_uuid: Any = _UNSET,
        rollback_version_uuid: Any = _UNSET,
        target_segment_id: Any = _UNSET,
        segment_ownership: Any = _UNSET,
        last_error: Any = _UNSET,
        operation_phase: Any = _UNSET,
        increment_rollback_attempts: bool = False,
        last_reconciled_at: Any = _UNSET,
    ) -> SnapshotRecord:
        """Enforce state-machine transitions and update operational metadata atomically."""
        if status is not None and status not in ALLOWED_ROLLOUT_STATUSES:
            raise ValueError(f"Invalid rollout status: {status!r}")
        if segment_ownership is not _UNSET:
            _assert_no_credentials(segment_ownership, "segment_ownership")
        if last_error is not _UNSET and last_error is not None:
            _assert_no_credentials(last_error, "last_error")

        now_iso = utc_now_iso()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM rollout_snapshots WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                if existing is None:
                    raise RolloutStateError(f"Unknown rollout_id: {rollout_id!r}")
                current_status = str(existing["status"])
                if expected_statuses is not None and current_status not in expected_statuses:
                    raise RolloutStateError(
                        f"Rollout {rollout_id!r} is in status {current_status!r}, "
                        f"expected one of {expected_statuses}."
                    )

                if status is not None and status != current_status:
                    allowed_next = ALLOWED_STATUS_TRANSITIONS.get(current_status, ())
                    if status not in allowed_next:
                        raise InvalidStateTransitionError(
                            f"Invalid rollout state transition for {rollout_id!r}: "
                            f"{current_status!r} -> {status!r}."
                        )

                assignments = ["updated_at = ?"]
                params: list[Any] = [now_iso]

                if status is not None:
                    assignments.append("status = ?")
                    params.append(status)
                if applied_version_uuid is not _UNSET:
                    assignments.append("applied_version_uuid = ?")
                    params.append(applied_version_uuid)
                if rollback_version_uuid is not _UNSET:
                    assignments.append("rollback_version_uuid = ?")
                    params.append(rollback_version_uuid)
                if target_segment_id is not _UNSET:
                    assignments.append("target_segment_id = ?")
                    params.append(target_segment_id)
                if segment_ownership is not _UNSET:
                    assignments.append("segment_ownership_json = ?")
                    params.append(json.dumps(segment_ownership, sort_keys=True))
                if last_error is not _UNSET:
                    assignments.append("last_error = ?")
                    params.append(last_error)
                if operation_phase is not _UNSET:
                    assignments.append("operation_phase = ?")
                    params.append(operation_phase)
                if increment_rollback_attempts:
                    assignments.append("rollback_attempts = rollback_attempts + 1")
                if last_reconciled_at is not _UNSET:
                    assignments.append("last_reconciled_at = ?")
                    params.append(last_reconciled_at)

                params.append(rollout_id)
                conn.execute(
                    f"UPDATE rollout_snapshots SET {', '.join(assignments)} WHERE rollout_id = ?",
                    tuple(params),
                )
                updated = conn.execute(
                    "SELECT * FROM rollout_snapshots WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert updated is not None
        return _row_to_record(updated)

    def acquire_apply_lock(self, rollout_id: str) -> SnapshotRecord:
        """Atomically transition SNAPSHOT_CAPTURED -> APPLYING before external calls."""
        return self.update_rollout_state(
            rollout_id,
            status="APPLYING",
            expected_statuses=("SNAPSHOT_CAPTURED",),
            operation_phase="LOCKED_FOR_APPLY",
            last_error=None,
        )

    def acquire_rollback_lock(self, rollout_id: str) -> tuple[str, SnapshotRecord]:
        """Atomically acquire ROLLING_BACK lock and return (prior_status, locked_record)."""
        eligible = ("ACTIVE", "ROLLBACK_PENDING", "ROLLBACK_FAILED")
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM rollout_snapshots WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                if existing is None:
                    raise RolloutStateError(f"Snapshot not found for rollout_id={rollout_id!r}.")
                prior_status = str(existing["status"])
                if prior_status not in eligible:
                    raise RolloutStateError(
                        f"Rollout {rollout_id!r} cannot be rolled back from status {prior_status!r}."
                    )
                if not existing["applied_version_uuid"] or existing["target_segment_id"] is None:
                    raise RolloutStateError(
                        f"Rollout {rollout_id!r} is missing applied_version_uuid or target_segment_id."
                    )
                now_iso = utc_now_iso()
                conn.execute(
                    """
                    UPDATE rollout_snapshots
                    SET status = 'ROLLING_BACK',
                        operation_phase = 'LOCKED_FOR_ROLLBACK',
                        rollback_attempts = rollback_attempts + 1,
                        updated_at = ?
                    WHERE rollout_id = ?
                    """,
                    (now_iso, rollout_id),
                )
                updated = conn.execute(
                    "SELECT * FROM rollout_snapshots WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert updated is not None
        return prior_status, _row_to_record(updated)

    # ------------------------------------------------------------------
    # Stage 3: Change requests, approvals, audit trail, and health checks
    # ------------------------------------------------------------------

    def _change_requests_ddl(self, table_name: str = "change_requests") -> str:
        req_status_list = ", ".join(f"'{s}'" for s in ALLOWED_REQUEST_STATUSES)
        return f"""
            CREATE TABLE IF NOT EXISTS {table_name} (
                request_id TEXT PRIMARY KEY CHECK (length(trim(request_id)) > 0),
                project_id INTEGER NOT NULL CHECK (project_id > 0),
                environment_id INTEGER NOT NULL CHECK (environment_id > 0),
                feature_id INTEGER NOT NULL CHECK (feature_id > 0),
                feature_name TEXT NOT NULL CHECK (length(trim(feature_name)) > 0),
                tenant_id TEXT NOT NULL CHECK (length(trim(tenant_id)) > 0),
                desired_enabled INTEGER NOT NULL CHECK (desired_enabled IN (0, 1)),
                requested_expiry_at TEXT,
                requested_duration_seconds INTEGER
                    CHECK (requested_duration_seconds IS NULL OR requested_duration_seconds > 0),
                applied_at TEXT,
                reason TEXT NOT NULL CHECK (length(trim(reason)) > 0),
                requester_id TEXT NOT NULL CHECK (length(trim(requester_id)) > 0),
                actor_type TEXT,
                actor_key TEXT,
                actor_subject TEXT,
                actor_issuer TEXT,
                actor_roles_json TEXT,
                identity_verified INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1)),
                authentication_method TEXT,
                status TEXT NOT NULL CHECK (status IN ({req_status_list})),
                rollout_id TEXT UNIQUE,
                idempotency_key TEXT,
                preview_json TEXT,
                previewed_at TEXT,
                created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
                updated_at TEXT NOT NULL CHECK (length(trim(updated_at)) > 0),
                CHECK (
                    (requested_expiry_at IS NOT NULL AND length(trim(requested_expiry_at)) > 0)
                    OR (requested_duration_seconds IS NOT NULL AND requested_duration_seconds > 0)
                )
            )
        """

    def _init_stage3_tables(self, conn: sqlite3.Connection) -> None:
        dec_list = ", ".join(f"'{d}'" for d in ALLOWED_APPROVAL_DECISIONS)
        existing_cr = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'change_requests'"
        ).fetchone()
        if existing_cr is None:
            conn.execute(self._change_requests_ddl("change_requests"))
        else:
            cr_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(change_requests)").fetchall()
            }
            if "requested_duration_seconds" not in cr_cols or "applied_at" not in cr_cols:
                conn.execute("DROP TABLE IF EXISTS change_requests__migrating")
                conn.execute(self._change_requests_ddl("change_requests__migrating"))
                conn.execute(
                    """
                    INSERT INTO change_requests__migrating (
                        request_id, project_id, environment_id, feature_id, feature_name,
                        tenant_id, desired_enabled, requested_expiry_at,
                        requested_duration_seconds, applied_at, reason, requester_id,
                        status, rollout_id, idempotency_key, preview_json, previewed_at,
                        created_at, updated_at
                    )
                    SELECT
                        request_id, project_id, environment_id, feature_id, feature_name,
                        tenant_id, desired_enabled, requested_expiry_at,
                        NULL, NULL, reason, requester_id,
                        status, rollout_id, idempotency_key, preview_json, previewed_at,
                        created_at, updated_at
                    FROM change_requests
                    """
                )
                conn.execute("DROP TABLE change_requests")
                conn.execute("ALTER TABLE change_requests__migrating RENAME TO change_requests")

        # Additive Stage 7B columns on change_requests (preserves all existing records)
        self._ensure_columns(
            conn,
            "change_requests",
            (
                ("actor_type", "TEXT"),
                ("actor_key", "TEXT"),
                ("actor_subject", "TEXT"),
                ("actor_issuer", "TEXT"),
                ("actor_roles_json", "TEXT"),
                (
                    "identity_verified",
                    "INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1))",
                ),
                ("authentication_method", "TEXT"),
            ),
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_change_requests_actor_key
            ON change_requests (actor_key, created_at DESC)
            """
        )
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_change_requests_active_scope
            ON change_requests (project_id, environment_id, feature_id, tenant_id)
            WHERE status IN ('PENDING_APPROVAL', 'APPROVED')
            """
        )
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_change_requests_idempotency
            ON change_requests (idempotency_key)
            WHERE idempotency_key IS NOT NULL
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_change_requests_tenant_created
            ON change_requests (tenant_id, created_at DESC)
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS approval_decisions (
                decision_id TEXT PRIMARY KEY CHECK (length(trim(decision_id)) > 0),
                request_id TEXT NOT NULL UNIQUE REFERENCES change_requests(request_id),
                decision TEXT NOT NULL CHECK (decision IN ({dec_list})),
                approver_id TEXT NOT NULL CHECK (length(trim(approver_id)) > 0),
                reason TEXT NOT NULL CHECK (length(trim(reason)) > 0),
                decided_at TEXT NOT NULL CHECK (length(trim(decided_at)) > 0),
                policy_self_approval_allowed INTEGER NOT NULL DEFAULT 0
                    CHECK (policy_self_approval_allowed IN (0, 1)),
                actor_type TEXT,
                actor_key TEXT,
                actor_subject TEXT,
                actor_issuer TEXT,
                actor_roles_json TEXT,
                identity_verified INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1)),
                authentication_method TEXT
            )
            """
        )
        # Additive Stage 7B columns on approval_decisions (never touches triggers or rows)
        self._ensure_columns(
            conn,
            "approval_decisions",
            (
                ("actor_type", "TEXT"),
                ("actor_key", "TEXT"),
                ("actor_subject", "TEXT"),
                ("actor_issuer", "TEXT"),
                ("actor_roles_json", "TEXT"),
                (
                    "identity_verified",
                    "INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1))",
                ),
                ("authentication_method", "TEXT"),
            ),
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE CHECK (length(trim(event_id)) > 0),
                event_type TEXT NOT NULL CHECK (length(trim(event_type)) > 0),
                request_id TEXT,
                rollout_id TEXT,
                tenant_id TEXT,
                feature_id INTEGER,
                actor_id TEXT,
                outcome TEXT NOT NULL CHECK (length(trim(outcome)) > 0),
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
                actor_type TEXT,
                actor_key TEXT,
                actor_subject TEXT,
                actor_issuer TEXT,
                actor_roles_json TEXT,
                identity_verified INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1)),
                authentication_method TEXT,
                trigger_source TEXT
            )
            """
        )
        # Additive Stage 7B columns on audit_events (never drops/rewrites immutable rows or triggers)
        self._ensure_columns(
            conn,
            "audit_events",
            (
                ("actor_type", "TEXT"),
                ("actor_key", "TEXT"),
                ("actor_subject", "TEXT"),
                ("actor_issuer", "TEXT"),
                ("actor_roles_json", "TEXT"),
                (
                    "identity_verified",
                    "INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1))",
                ),
                ("authentication_method", "TEXT"),
                ("trigger_source", "TEXT"),
            ),
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_events_rollout ON audit_events (rollout_id, seq)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_events_request ON audit_events (request_id, seq)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_events_actor_key ON audit_events (actor_key, seq)"
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'Audit events are append-only');
            END
            """
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'Audit events are append-only');
            END
            """
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_approval_decisions_no_update
            BEFORE UPDATE ON approval_decisions
            BEGIN
                SELECT RAISE(ABORT, 'Approval decisions are immutable');
            END
            """
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_approval_decisions_no_delete
            BEFORE DELETE ON approval_decisions
            BEGIN
                SELECT RAISE(ABORT, 'Approval decisions are immutable');
            END
            """
        )

    def _ensure_columns(
        self,
        conn: sqlite3.Connection,
        table_name: str,
        columns_ddl: tuple[tuple[str, str], ...],
    ) -> None:
        existing_cols = {
            str(r["name"])
            for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        }
        for col_name, col_def in columns_ddl:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}")

    def _init_stage4_tables(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS worker_rollout_state (
                rollout_id TEXT PRIMARY KEY REFERENCES rollout_snapshots(rollout_id),
                expiry_detected_at TEXT,
                retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
                next_retry_at TEXT,
                manual_intervention_required INTEGER NOT NULL DEFAULT 0
                    CHECK (manual_intervention_required IN (0, 1)),
                manual_intervention_reason TEXT,
                last_worker_error TEXT,
                last_attempt_at TEXT,
                processing_owner TEXT,
                lease_expires_at TEXT,
                updated_at TEXT NOT NULL CHECK (length(trim(updated_at)) > 0)
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_worker_rollout_state_retry
            ON worker_rollout_state (manual_intervention_required, next_retry_at)
            """
        )

    def _sanitize_for_persistence(self, value: Any, path: str) -> Any:
        masked = mask_data_secrets(value, self._secrets) if self._secrets else copy.deepcopy(value)
        _assert_no_credentials(masked, path)
        return masked

    def _resolve_actor_fields(
        self,
        *,
        principal: Principal | None = None,
        fallback_actor_id: str | None = None,
        fallback_auth_method: str | None = None,
        trigger_source: str | None = None,
    ) -> dict[str, Any]:
        if principal is not None:
            actor_id = self._sanitize_for_persistence(principal.actor_key, "actor.actor_key")
            return {
                "actor_id": actor_id,
                "actor_type": principal.actor_type,
                "actor_key": actor_id,
                "actor_subject": self._sanitize_for_persistence(
                    principal.subject_id, "actor.subject_id"
                ),
                "actor_issuer": self._sanitize_for_persistence(principal.issuer, "actor.issuer"),
                "actor_roles": tuple(principal.role_values),
                "actor_roles_json": json.dumps(list(principal.role_values)),
                "identity_verified": bool(principal.identity_verified),
                "authentication_method": principal.authentication_method,
                "trigger_source": trigger_source,
            }

        sanitized_actor = (
            self._sanitize_for_persistence(fallback_actor_id.strip(), "actor.actor_id")
            if fallback_actor_id and fallback_actor_id.strip()
            else None
        )
        return {
            "actor_id": sanitized_actor,
            "actor_type": None,
            "actor_key": None,
            "actor_subject": None,
            "actor_issuer": None,
            "actor_roles": (),
            "actor_roles_json": None,
            "identity_verified": False,
            "authentication_method": fallback_auth_method,
            "trigger_source": trigger_source,
        }

    def _insert_audit_row(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        outcome: str,
        request_id: str | None = None,
        rollout_id: str | None = None,
        tenant_id: str | None = None,
        feature_id: int | None = None,
        actor_id: str | None = None,
        principal: Principal | None = None,
        trigger_source: str | None = None,
        details: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> AuditEventRecord:
        details_payload = dict(details or {})
        fallback_auth_method = (
            str(details_payload["auth_method"])
            if isinstance(details_payload.get("auth_method"), str)
            else None
        )
        resolved = self._resolve_actor_fields(
            principal=principal,
            fallback_actor_id=actor_id,
            fallback_auth_method=fallback_auth_method,
            trigger_source=trigger_source
            or (
                str(details_payload["trigger_source"])
                if isinstance(details_payload.get("trigger_source"), str)
                else None
            ),
        )
        if principal is not None:
            details_payload.setdefault("auth_method", principal.authentication_method)
            details_payload.setdefault("actor_type", principal.actor_type)
            details_payload.setdefault("actor_key", principal.actor_key)
            details_payload.setdefault("actor_subject", principal.subject_id)
            details_payload.setdefault("actor_issuer", principal.issuer)
            details_payload.setdefault("actor_roles", list(principal.role_values))
            details_payload.setdefault("actor_identity_verified", principal.identity_verified)
            if resolved["trigger_source"] is not None:
                details_payload.setdefault("trigger_source", resolved["trigger_source"])
                if principal.actor_type == "human":
                    details_payload.setdefault("triggered_by", principal.actor_key)

        sanitized_details = self._sanitize_for_persistence(details_payload, "audit.details")
        record = AuditEventRecord(
            event_id=str(uuid.uuid4()),
            event_type=event_type,
            request_id=request_id,
            rollout_id=rollout_id,
            tenant_id=tenant_id,
            feature_id=feature_id,
            actor_id=resolved["actor_id"],
            outcome=outcome,
            details=sanitized_details,
            created_at=created_at or utc_now_iso(),
            actor_type=resolved["actor_type"],
            actor_key=resolved["actor_key"],
            actor_subject=resolved["actor_subject"],
            actor_issuer=resolved["actor_issuer"],
            actor_roles=resolved["actor_roles"],
            identity_verified=resolved["identity_verified"],
            authentication_method=resolved["authentication_method"],
            trigger_source=resolved["trigger_source"],
        )
        conn.execute(
            """
            INSERT INTO audit_events (
                event_id, event_type, request_id, rollout_id, tenant_id,
                feature_id, actor_id, outcome, details_json, created_at,
                actor_type, actor_key, actor_subject, actor_issuer,
                actor_roles_json, identity_verified, authentication_method, trigger_source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.event_id,
                record.event_type,
                record.request_id,
                record.rollout_id,
                record.tenant_id,
                record.feature_id,
                record.actor_id,
                record.outcome,
                json.dumps(record.details, sort_keys=True),
                record.created_at,
                record.actor_type,
                record.actor_key,
                record.actor_subject,
                record.actor_issuer,
                resolved["actor_roles_json"],
                1 if record.identity_verified else 0,
                record.authentication_method,
                record.trigger_source,
            ),
        )
        return record

    def check_health(self) -> dict[str, Any]:
        """Execute a read-only SQLite health query without altering database state."""
        with self._connection() as conn:
            conn.execute("SELECT 1").fetchone()
            snap_row = conn.execute("SELECT COUNT(*) AS cnt FROM rollout_snapshots").fetchone()
            req_row = conn.execute("SELECT COUNT(*) AS cnt FROM change_requests").fetchone()
        return {
            "connected": True,
            "snapshot_count": int(snap_row["cnt"]) if snap_row else 0,
            "request_count": int(req_row["cnt"]) if req_row else 0,
        }

    def create_change_request(
        self,
        *,
        project_id: int,
        environment_id: int,
        feature_id: int,
        feature_name: str,
        tenant_id: str,
        desired_enabled: bool,
        requested_expiry_at: str | None = None,
        requested_duration_seconds: int | None = None,
        reason: str,
        requester_id: str | None = None,
        principal: Principal | None = None,
        request_id: str | None = None,
        idempotency_key: str | None = None,
        auth_method: str | None = None,
    ) -> ChangeRequestRecord:
        """Create a PENDING_APPROVAL change request and audit event atomically."""
        if requested_expiry_at is None and requested_duration_seconds is None:
            raise ValueError("Either requested_expiry_at or requested_duration_seconds must be provided")
        if requested_expiry_at is not None and requested_duration_seconds is not None:
            raise ValueError("Provide either requested_expiry_at or requested_duration_seconds, not both")
        if principal is None and (requester_id is None or not requester_id.strip()):
            raise ValueError("Either principal or non-empty requester_id must be provided")
        clean_tenant = tenant_id.strip()
        clean_feature_name = feature_name.strip()
        clean_reason = self._sanitize_for_persistence(reason.strip(), "change_request.reason")
        actor_fields = self._resolve_actor_fields(
            principal=principal,
            fallback_actor_id=requester_id,
            fallback_auth_method=auth_method,
            trigger_source="manual_api" if (principal is not None or auth_method is not None) else None,
        )
        clean_requester = str(actor_fields["actor_id"])
        clean_idem = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        resolved_request_id = (
            request_id.strip() if request_id and request_id.strip() else str(uuid.uuid4())
        )
        now_iso = utc_now_iso()
        active_placeholders = ", ".join("?" for _ in ACTIVE_ROLLOUT_STATUSES)

        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                active_rollout = conn.execute(
                    f"""
                    SELECT rollout_id, status FROM rollout_snapshots
                    WHERE project_id = ?
                      AND environment_id = ?
                      AND feature_id = ?
                      AND tenant_id = ?
                      AND status IN ({active_placeholders})
                    """,
                    (project_id, environment_id, feature_id, clean_tenant, *ACTIVE_ROLLOUT_STATUSES),
                ).fetchone()
                if active_rollout is not None:
                    raise DuplicateRequestError(
                        f"An active or unresolved rollout ({active_rollout['rollout_id']!r}, "
                        f"status={active_rollout['status']!r}) already exists for "
                        f"tenant_id={clean_tenant!r} and feature_id={feature_id}."
                    )

                conn.execute(
                    """
                    INSERT INTO change_requests (
                        request_id, project_id, environment_id, feature_id, feature_name,
                        tenant_id, desired_enabled, requested_expiry_at,
                        requested_duration_seconds, applied_at, reason, requester_id,
                        actor_type, actor_key, actor_subject, actor_issuer,
                        actor_roles_json, identity_verified, authentication_method,
                        status, rollout_id, idempotency_key, preview_json, previewed_at,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', NULL, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        resolved_request_id,
                        project_id,
                        environment_id,
                        feature_id,
                        clean_feature_name,
                        clean_tenant,
                        1 if desired_enabled else 0,
                        requested_expiry_at,
                        requested_duration_seconds,
                        clean_reason,
                        clean_requester,
                        actor_fields["actor_type"],
                        actor_fields["actor_key"],
                        actor_fields["actor_subject"],
                        actor_fields["actor_issuer"],
                        actor_fields["actor_roles_json"],
                        1 if actor_fields["identity_verified"] else 0,
                        actor_fields["authentication_method"],
                        clean_idem,
                        now_iso,
                        now_iso,
                    ),
                )
                created_details: dict[str, Any] = {
                    "feature_name": clean_feature_name,
                    "desired_enabled": desired_enabled,
                    "requested_expiry_at": requested_expiry_at,
                    "requested_duration_seconds": requested_duration_seconds,
                    "reason": clean_reason,
                }
                if auth_method is not None and principal is None:
                    created_details["auth_method"] = auth_method
                    created_details["actor_identity_verified"] = False
                    created_details["trigger_source"] = "manual_api"
                    created_details["triggered_by"] = clean_requester
                self._insert_audit_row(
                    conn,
                    event_type="REQUEST_CREATED",
                    outcome="SUCCESS",
                    request_id=resolved_request_id,
                    tenant_id=clean_tenant,
                    feature_id=feature_id,
                    actor_id=clean_requester,
                    principal=principal,
                    trigger_source="manual_api" if (principal is not None or auth_method is not None) else None,
                    details=created_details,
                    created_at=now_iso,
                )
                row = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (resolved_request_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise DuplicateRequestError(
                    f"Duplicate change request rejected for tenant_id={clean_tenant!r}, "
                    f"feature_id={feature_id} (an open request or matching idempotency key already exists)."
                ) from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert row is not None
        return _row_to_change_request(row)

    def get_change_request(self, request_id: str, *, tenant_id: str | None = None) -> ChangeRequestRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM change_requests WHERE request_id = ? AND (? IS NULL OR tenant_id = ?)",
                (request_id, tenant_id, tenant_id),
            ).fetchone()
        return _row_to_change_request(row) if row is not None else None

    def get_change_request_by_rollout_id(
        self, rollout_id: str, *, tenant_id: str | None = None
    ) -> ChangeRequestRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM change_requests WHERE rollout_id = ? AND (? IS NULL OR tenant_id = ?)",
                (rollout_id, tenant_id, tenant_id),
            ).fetchone()
        return _row_to_change_request(row) if row is not None else None

    def list_change_requests(
        self,
        *,
        status: str | None = None,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[ChangeRequestRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        with self._connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM change_requests {where_sql} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [_row_to_change_request(row) for row in rows]

    def save_request_preview(
        self,
        request_id: str,
        preview_summary: dict[str, Any],
        *,
        actor_id: str | None = None,
        principal: Principal | None = None,
        auth_method: str | None = None,
    ) -> ChangeRequestRecord:
        sanitized_preview = self._sanitize_for_persistence(preview_summary, "preview_summary")
        now_iso = utc_now_iso()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if existing is None:
                    raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
                conn.execute(
                    """
                    UPDATE change_requests
                    SET preview_json = ?, previewed_at = ?, updated_at = ?
                    WHERE request_id = ?
                    """,
                    (json.dumps(sanitized_preview, sort_keys=True), now_iso, now_iso, request_id),
                )
                preview_details: dict[str, Any] = {
                    "can_apply": sanitized_preview.get("can_apply"),
                    "live_version_uuid": sanitized_preview.get("live_version_uuid"),
                    "warnings": sanitized_preview.get("warnings", []),
                    "blocking_reasons": sanitized_preview.get("blocking_reasons", []),
                }
                if auth_method is not None and principal is None:
                    preview_details["auth_method"] = auth_method
                    preview_details["actor_identity_verified"] = False
                    preview_details["trigger_source"] = "manual_api"
                    preview_details["triggered_by"] = actor_id.strip() if actor_id and actor_id.strip() else "unknown_operator"
                self._insert_audit_row(
                    conn,
                    event_type="REQUEST_PREVIEWED",
                    outcome="SUCCESS" if sanitized_preview.get("can_apply") else "INFO",
                    request_id=request_id,
                    tenant_id=str(existing["tenant_id"]),
                    feature_id=int(existing["feature_id"]),
                    actor_id=principal.actor_key if principal is not None else actor_id,
                    principal=principal,
                    trigger_source="manual_api" if (principal is not None or auth_method is not None) else None,
                    details=preview_details,
                    created_at=now_iso,
                )
                updated = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert updated is not None
        return _row_to_change_request(updated)

    def record_approval_decision(
        self,
        request_id: str,
        *,
        decision: str,
        approver_id: str | None = None,
        principal: Principal | None = None,
        reason: str,
        allow_self_approval: bool = False,
        require_verified_identity: bool = False,
        auth_method: str | None = None,
    ) -> tuple[ChangeRequestRecord, ApprovalDecisionRecord]:
        if decision not in ALLOWED_APPROVAL_DECISIONS:
            raise ValueError(f"Unsupported approval decision: {decision!r}")
        if principal is None and (approver_id is None or not approver_id.strip()):
            raise ValueError("Either principal or non-empty approver_id must be provided")
        actor_fields = self._resolve_actor_fields(
            principal=principal,
            fallback_actor_id=approver_id,
            fallback_auth_method=auth_method,
            trigger_source="manual_api" if (principal is not None or auth_method is not None) else None,
        )
        if actor_fields["actor_type"] == "service":
            raise AuthorizationError("Service principals are not permitted to approve or reject change requests.")
        if require_verified_identity and (
            not actor_fields["identity_verified"]
            or not actor_fields["actor_key"]
            or not actor_fields["actor_issuer"]
            or not actor_fields["actor_subject"]
        ):
            raise AuthorizationError(
                "Verified human OIDC identity is required for approval decisions in production."
            )

        clean_approver = str(actor_fields["actor_id"])
        clean_reason = self._sanitize_for_persistence(reason.strip(), "approval.reason")
        now_iso = utc_now_iso()

        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                req_row = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if req_row is None:
                    raise RequestNotFoundError(f"Change request {request_id!r} was not found.")

                existing_decision = conn.execute(
                    "SELECT * FROM approval_decisions WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if str(req_row["status"]) != "PENDING_APPROVAL" or existing_decision is not None:
                    raise ApprovalConflictError(
                        f"Change request {request_id!r} already has status {req_row['status']!r} "
                        "and cannot accept a new approval decision."
                    )

                req_actor_key = _row_get(req_row, "actor_key")
                req_actor_issuer = _row_get(req_row, "actor_issuer")
                req_actor_subject = _row_get(req_row, "actor_subject")
                req_identity_verified = bool(_row_get(req_row, "identity_verified"))

                if require_verified_identity and (
                    not req_identity_verified or not req_actor_key or not req_actor_issuer or not req_actor_subject
                ):
                    conn.execute("ROLLBACK")
                    raise AuthorizationError(
                        "Cannot approve request without verified requester identity in production."
                    )

                is_self_approval = False
                if actor_fields["actor_key"] and req_actor_key:
                    is_self_approval = str(actor_fields["actor_key"]) == str(req_actor_key)
                elif (
                    actor_fields["actor_issuer"]
                    and actor_fields["actor_subject"]
                    and req_actor_issuer
                    and req_actor_subject
                ):
                    is_self_approval = (
                        str(actor_fields["actor_issuer"]) == str(req_actor_issuer)
                        and str(actor_fields["actor_subject"]) == str(req_actor_subject)
                    )
                else:
                    is_self_approval = (
                        clean_approver.lower() == str(req_row["requester_id"]).strip().lower()
                    )

                if decision == "APPROVED" and not allow_self_approval and is_self_approval:
                    blocked_details: dict[str, Any] = {
                        "requester_id": str(req_row["requester_id"]),
                        "requester_actor_key": req_actor_key,
                        "reason": clean_reason,
                    }
                    if auth_method is not None and principal is None:
                        blocked_details["auth_method"] = auth_method
                        blocked_details["actor_identity_verified"] = False
                        blocked_details["trigger_source"] = "manual_api"
                        blocked_details["triggered_by"] = clean_approver
                    self._insert_audit_row(
                        conn,
                        event_type="APPROVAL_BLOCKED_SELF_APPROVAL",
                        outcome="FAILURE",
                        request_id=request_id,
                        tenant_id=str(req_row["tenant_id"]),
                        feature_id=int(req_row["feature_id"]),
                        actor_id=clean_approver,
                        principal=principal,
                        trigger_source="manual_api" if (principal is not None or auth_method is not None) else None,
                        details=blocked_details,
                        created_at=now_iso,
                    )
                    conn.execute("COMMIT")
                    raise SelfApprovalError(
                        f"Self-approval is disabled: requester {req_row['requester_id']!r} cannot approve their own request."
                    )

                decision_id = str(uuid.uuid4())
                conn.execute(
                    """
                    INSERT INTO approval_decisions (
                        decision_id, request_id, decision, approver_id, reason,
                        decided_at, policy_self_approval_allowed,
                        actor_type, actor_key, actor_subject, actor_issuer,
                        actor_roles_json, identity_verified, authentication_method
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        decision_id,
                        request_id,
                        decision,
                        clean_approver,
                        clean_reason,
                        now_iso,
                        1 if allow_self_approval else 0,
                        actor_fields["actor_type"],
                        actor_fields["actor_key"],
                        actor_fields["actor_subject"],
                        actor_fields["actor_issuer"],
                        actor_fields["actor_roles_json"],
                        1 if actor_fields["identity_verified"] else 0,
                        actor_fields["authentication_method"],
                    ),
                )
                conn.execute(
                    "UPDATE change_requests SET status = ?, updated_at = ? WHERE request_id = ?",
                    (decision, now_iso, request_id),
                )
                decision_details: dict[str, Any] = {
                    "decision_id": decision_id,
                    "decision": decision,
                    "reason": clean_reason,
                    "requester_id": str(req_row["requester_id"]),
                    "requester_actor_key": req_actor_key,
                }
                if auth_method is not None and principal is None:
                    decision_details["auth_method"] = auth_method
                    decision_details["actor_identity_verified"] = False
                    decision_details["trigger_source"] = "manual_api"
                    decision_details["triggered_by"] = clean_approver
                self._insert_audit_row(
                    conn,
                    event_type="REQUEST_APPROVED" if decision == "APPROVED" else "REQUEST_REJECTED",
                    outcome="SUCCESS",
                    request_id=request_id,
                    tenant_id=str(req_row["tenant_id"]),
                    feature_id=int(req_row["feature_id"]),
                    actor_id=clean_approver,
                    principal=principal,
                    trigger_source="manual_api" if (principal is not None or auth_method is not None) else None,
                    details=decision_details,
                    created_at=now_iso,
                )
                updated_req = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                dec_row = conn.execute(
                    "SELECT * FROM approval_decisions WHERE decision_id = ?",
                    (decision_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except (SelfApprovalError, AuthorizationError):
                raise
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise ApprovalConflictError(
                    f"Concurrent or duplicate approval decision for request {request_id!r}."
                ) from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert updated_req is not None and dec_row is not None
        return _row_to_change_request(updated_req), _row_to_approval_decision(dec_row)

    def get_approval_decision(self, request_id: str) -> ApprovalDecisionRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM approval_decisions WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        return _row_to_approval_decision(row) if row is not None else None

    def link_request_rollout(
        self,
        request_id: str,
        *,
        rollout_id: str,
    ) -> ChangeRequestRecord:
        now_iso = utc_now_iso()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                req_row = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if req_row is None:
                    raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
                if str(req_row["status"]) != "APPROVED":
                    raise ApprovalConflictError(
                        f"Change request {request_id!r} must be APPROVED before apply (status={req_row['status']!r})."
                    )
                if req_row["rollout_id"] is not None:
                    raise ApprovalConflictError(
                        f"Change request {request_id!r} is already linked to rollout {req_row['rollout_id']!r}."
                    )
                dec_row = conn.execute(
                    "SELECT * FROM approval_decisions WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if dec_row is None or str(dec_row["decision"]) != "APPROVED":
                    raise ApprovalConflictError(
                        f"Change request {request_id!r} does not have an APPROVED decision record."
                    )
                conn.execute(
                    "UPDATE change_requests SET rollout_id = ?, updated_at = ? WHERE request_id = ?",
                    (rollout_id, now_iso, request_id),
                )
                updated = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert updated is not None
        return _row_to_change_request(updated)

    def update_request_status(self, request_id: str, *, status: str) -> ChangeRequestRecord:
        if status not in ALLOWED_REQUEST_STATUSES:
            raise ValueError(f"Invalid request status: {status!r}")
        now_iso = utc_now_iso()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if row is None:
                    raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
                conn.execute(
                    "UPDATE change_requests SET status = ?, updated_at = ? WHERE request_id = ?",
                    (status, now_iso, request_id),
                )
                updated = conn.execute(
                    "SELECT * FROM change_requests WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert updated is not None
        return _row_to_change_request(updated)

    def finalize_applied_expiry(
        self,
        rollout_id: str,
        *,
        request_id: str | None = None,
        applied_at: str,
        requested_expiry_at: str | None = None,
    ) -> tuple[SnapshotRecord, ChangeRequestRecord | None]:
        """Atomically persist applied_at and effective UTC expiry upon successful activation."""
        now_iso = utc_now_iso()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                snap_row = conn.execute(
                    "SELECT * FROM rollout_snapshots WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                if snap_row is None:
                    raise RolloutStateError(f"Unknown rollout_id: {rollout_id!r}")
                if str(snap_row["status"]) != "ACTIVE":
                    raise RolloutStateError(
                        f"Cannot finalize applied expiry for rollout {rollout_id!r} in status {snap_row['status']!r}."
                    )

                snap_assignments = ["applied_at = ?", "updated_at = ?"]
                snap_params: list[Any] = [applied_at, now_iso]
                effective_expiry = snap_row["requested_expiry_at"]
                if requested_expiry_at is not None:
                    if effective_expiry is not None:
                        raise RolloutStateError(
                            f"Refusing to overwrite existing approved expiry on rollout {rollout_id!r}."
                        )
                    snap_assignments.append("requested_expiry_at = ?")
                    snap_params.append(requested_expiry_at)
                    effective_expiry = requested_expiry_at

                snap_params.append(rollout_id)
                conn.execute(
                    f"UPDATE rollout_snapshots SET {', '.join(snap_assignments)} WHERE rollout_id = ?",
                    tuple(snap_params),
                )

                updated_req_row = None
                if request_id is not None:
                    req_row = conn.execute(
                        "SELECT * FROM change_requests WHERE request_id = ?",
                        (request_id,),
                    ).fetchone()
                    if req_row is None:
                        raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
                    conn.execute(
                        """
                        UPDATE change_requests
                        SET status = 'APPLIED',
                            applied_at = ?,
                            requested_expiry_at = ?,
                            updated_at = ?
                        WHERE request_id = ?
                        """,
                        (applied_at, effective_expiry, now_iso, request_id),
                    )
                    updated_req_row = conn.execute(
                        "SELECT * FROM change_requests WHERE request_id = ?",
                        (request_id,),
                    ).fetchone()

                updated_snap_row = conn.execute(
                    "SELECT * FROM rollout_snapshots WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert updated_snap_row is not None
        return (
            _row_to_record(updated_snap_row),
            _row_to_change_request(updated_req_row) if updated_req_row is not None else None,
        )

    def record_audit_event(
        self,
        *,
        event_type: str,
        outcome: str,
        request_id: str | None = None,
        rollout_id: str | None = None,
        tenant_id: str | None = None,
        feature_id: int | None = None,
        actor_id: str | None = None,
        principal: Principal | None = None,
        trigger_source: str | None = None,
        details: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> AuditEventRecord:
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                event = self._insert_audit_row(
                    conn,
                    event_type=event_type,
                    outcome=outcome,
                    request_id=request_id,
                    rollout_id=rollout_id,
                    tenant_id=tenant_id,
                    feature_id=feature_id,
                    actor_id=actor_id,
                    principal=principal,
                    trigger_source=trigger_source,
                    details=details,
                    created_at=created_at,
                )
                conn.execute("COMMIT")
                return event
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_audit_events(
        self,
        *,
        request_id: str | None = None,
        rollout_id: str | None = None,
        event_type: str | None = None,
        tenant_id: str | None = None,
        limit: int = 200,
    ) -> list[AuditEventRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if request_id is not None:
            clauses.append("request_id = ?")
            params.append(request_id)
        if rollout_id is not None:
            clauses.append("rollout_id = ?")
            params.append(rollout_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 1000)))
        with self._connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_events {where_sql} ORDER BY seq ASC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [_row_to_audit_event(row) for row in rows]

    def list_audit_events_for_rollout(
        self, rollout_id: str, *, tenant_id: str | None = None
    ) -> list[AuditEventRecord]:
        """Return chronological audit events tied directly to rollout_id or its linked change request."""
        with self._connection() as conn:
            req_row = conn.execute(
                "SELECT request_id FROM change_requests WHERE rollout_id = ? AND (? IS NULL OR tenant_id = ?)",
                (rollout_id, tenant_id, tenant_id),
            ).fetchone()
            linked_request_id = str(req_row["request_id"]) if req_row is not None else None
            if linked_request_id is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM audit_events
                    WHERE (rollout_id = ? OR request_id = ?)
                      AND (? IS NULL OR tenant_id = ?)
                    ORDER BY seq ASC
                    """,
                    (rollout_id, linked_request_id, tenant_id, tenant_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE rollout_id = ? AND (? IS NULL OR tenant_id = ?) ORDER BY seq ASC",
                    (rollout_id, tenant_id, tenant_id),
                ).fetchall()
        return [_row_to_audit_event(row) for row in rows]

    # ------------------------------------------------------------------
    # Stage 4: Durable worker state, leasing, expiry discovery, recovery
    # ------------------------------------------------------------------

    def get_worker_rollout_state(self, rollout_id: str) -> WorkerRolloutStateRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM worker_rollout_state WHERE rollout_id = ?",
                (rollout_id,),
            ).fetchone()
        return _row_to_worker_state(row) if row is not None else None

    def try_claim_worker_rollout(
        self,
        rollout_id: str,
        *,
        owner_id: str,
        lease_seconds: int = 60,
        now: datetime | None = None,
        allow_manual_intervention: bool = False,
    ) -> bool:
        """Atomically claim a short lease on a rollout_id so concurrent workers cannot overlap."""
        now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = now_dt.isoformat()
        lease_until_iso = (now_dt + timedelta(seconds=max(1, int(lease_seconds)))).isoformat()

        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                snap = conn.execute(
                    "SELECT status FROM rollout_snapshots WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                if snap is None or str(snap["status"]) in TERMINAL_ROLLOUT_STATUSES:
                    conn.execute("ROLLBACK")
                    return False

                existing = conn.execute(
                    "SELECT * FROM worker_rollout_state WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO worker_rollout_state (
                            rollout_id, processing_owner, lease_expires_at, updated_at
                        ) VALUES (?, ?, ?, ?)
                        """,
                        (rollout_id, owner_id, lease_until_iso, now_iso),
                    )
                    conn.execute("COMMIT")
                    return True

                if not allow_manual_intervention and int(existing["manual_intervention_required"]) == 1:
                    conn.execute("ROLLBACK")
                    return False

                current_owner = existing["processing_owner"]
                lease_expires = _parse_utc_datetime(existing["lease_expires_at"])
                if (
                    current_owner is not None
                    and current_owner != owner_id
                    and lease_expires is not None
                    and lease_expires > now_dt
                ):
                    conn.execute("ROLLBACK")
                    return False

                conn.execute(
                    """
                    UPDATE worker_rollout_state
                    SET processing_owner = ?, lease_expires_at = ?, updated_at = ?
                    WHERE rollout_id = ?
                    """,
                    (owner_id, lease_until_iso, now_iso, rollout_id),
                )
                conn.execute("COMMIT")
                return True
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def release_worker_rollout_claim(self, rollout_id: str, *, owner_id: str) -> None:
        now_iso = utc_now_iso()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    UPDATE worker_rollout_state
                    SET processing_owner = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE rollout_id = ? AND processing_owner = ?
                    """,
                    (now_iso, rollout_id, owner_id),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def upsert_worker_rollout_state(
        self,
        rollout_id: str,
        *,
        expiry_detected_at: Any = _UNSET,
        retry_count: Any = _UNSET,
        next_retry_at: Any = _UNSET,
        manual_intervention_required: Any = _UNSET,
        manual_intervention_reason: Any = _UNSET,
        last_worker_error: Any = _UNSET,
        last_attempt_at: Any = _UNSET,
        clear_owner_id: str | None = None,
    ) -> WorkerRolloutStateRecord:
        if last_worker_error is not _UNSET and last_worker_error is not None:
            last_worker_error = self._sanitize_for_persistence(
                str(last_worker_error), "worker_state.last_worker_error"
            )
        if manual_intervention_reason is not _UNSET and manual_intervention_reason is not None:
            manual_intervention_reason = self._sanitize_for_persistence(
                str(manual_intervention_reason), "worker_state.manual_intervention_reason"
            )
        now_iso = utc_now_iso()

        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM worker_rollout_state WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO worker_rollout_state (
                            rollout_id, expiry_detected_at, retry_count, next_retry_at,
                            manual_intervention_required, manual_intervention_reason,
                            last_worker_error, last_attempt_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rollout_id,
                            None if expiry_detected_at is _UNSET else expiry_detected_at,
                            0 if retry_count is _UNSET else int(retry_count),
                            None if next_retry_at is _UNSET else next_retry_at,
                            0 if manual_intervention_required is _UNSET else (1 if manual_intervention_required else 0),
                            None if manual_intervention_reason is _UNSET else manual_intervention_reason,
                            None if last_worker_error is _UNSET else last_worker_error,
                            None if last_attempt_at is _UNSET else last_attempt_at,
                            now_iso,
                        ),
                    )
                else:
                    assignments = ["updated_at = ?"]
                    params: list[Any] = [now_iso]
                    if expiry_detected_at is not _UNSET:
                        assignments.append("expiry_detected_at = ?")
                        params.append(expiry_detected_at)
                    if retry_count is not _UNSET:
                        assignments.append("retry_count = ?")
                        params.append(int(retry_count))
                    if next_retry_at is not _UNSET:
                        assignments.append("next_retry_at = ?")
                        params.append(next_retry_at)
                    if manual_intervention_required is not _UNSET:
                        assignments.append("manual_intervention_required = ?")
                        params.append(1 if manual_intervention_required else 0)
                    if manual_intervention_reason is not _UNSET:
                        assignments.append("manual_intervention_reason = ?")
                        params.append(manual_intervention_reason)
                    if last_worker_error is not _UNSET:
                        assignments.append("last_worker_error = ?")
                        params.append(last_worker_error)
                    if last_attempt_at is not _UNSET:
                        assignments.append("last_attempt_at = ?")
                        params.append(last_attempt_at)
                    if clear_owner_id is not None and existing["processing_owner"] == clear_owner_id:
                        assignments.append("processing_owner = NULL")
                        assignments.append("lease_expires_at = NULL")
                    params.append(rollout_id)
                    conn.execute(
                        f"UPDATE worker_rollout_state SET {', '.join(assignments)} WHERE rollout_id = ?",
                        tuple(params),
                    )
                row = conn.execute(
                    "SELECT * FROM worker_rollout_state WHERE rollout_id = ?",
                    (rollout_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        assert row is not None
        return _row_to_worker_state(row)

    def list_due_expired_rollouts(
        self,
        *,
        now: datetime | None = None,
    ) -> list[tuple[SnapshotRecord, WorkerRolloutStateRecord | None]]:
        """Return ACTIVE/recoverable rollouts whose UTC requested_expiry_at <= now and retry window is due."""
        now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        eligible_statuses = ("ACTIVE", "ROLLBACK_PENDING", "ROLLBACK_FAILED")
        placeholders = ", ".join("?" for _ in eligible_statuses)

        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT s.*,
                       w.rollout_id AS w_rollout_id,
                       w.expiry_detected_at AS w_expiry_detected_at,
                       w.retry_count AS w_retry_count,
                       w.next_retry_at AS w_next_retry_at,
                       w.manual_intervention_required AS w_manual_intervention_required,
                       w.manual_intervention_reason AS w_manual_intervention_reason,
                       w.last_worker_error AS w_last_worker_error,
                       w.last_attempt_at AS w_last_attempt_at,
                       w.processing_owner AS w_processing_owner,
                       w.lease_expires_at AS w_lease_expires_at,
                       w.updated_at AS w_updated_at
                FROM rollout_snapshots s
                LEFT JOIN worker_rollout_state w ON w.rollout_id = s.rollout_id
                WHERE s.status IN ({placeholders})
                  AND s.requested_expiry_at IS NOT NULL
                ORDER BY s.requested_expiry_at ASC, s.created_at ASC
                """,
                eligible_statuses,
            ).fetchall()

        results: list[tuple[SnapshotRecord, WorkerRolloutStateRecord | None]] = []
        for row in rows:
            snap = _row_to_record(row)
            w_state = _prefixed_worker_state(row)
            expiry_dt = _parse_utc_datetime(snap.requested_expiry_at)
            if expiry_dt is None or expiry_dt > now_dt:
                continue
            if w_state is not None:
                if w_state.manual_intervention_required:
                    continue
                next_retry_dt = _parse_utc_datetime(w_state.next_retry_at)
                if next_retry_dt is not None and next_retry_dt > now_dt:
                    continue
                lease_dt = _parse_utc_datetime(w_state.lease_expires_at)
                if w_state.processing_owner is not None and lease_dt is not None and lease_dt > now_dt:
                    continue
            results.append((snap, w_state))
        return results

    def list_abandoned_rollouts(
        self,
        *,
        now: datetime | None = None,
    ) -> list[tuple[SnapshotRecord, WorkerRolloutStateRecord | None]]:
        """Return rollouts stuck in APPLYING/APPLY_UNCERTAIN/ROLLING_BACK/ROLLBACK_UNCERTAIN without live lease."""
        now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        abandoned_statuses = ("APPLYING", "APPLY_UNCERTAIN", "ROLLING_BACK", "ROLLBACK_UNCERTAIN")
        placeholders = ", ".join("?" for _ in abandoned_statuses)

        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT s.*,
                       w.rollout_id AS w_rollout_id,
                       w.expiry_detected_at AS w_expiry_detected_at,
                       w.retry_count AS w_retry_count,
                       w.next_retry_at AS w_next_retry_at,
                       w.manual_intervention_required AS w_manual_intervention_required,
                       w.manual_intervention_reason AS w_manual_intervention_reason,
                       w.last_worker_error AS w_last_worker_error,
                       w.last_attempt_at AS w_last_attempt_at,
                       w.processing_owner AS w_processing_owner,
                       w.lease_expires_at AS w_lease_expires_at,
                       w.updated_at AS w_updated_at
                FROM rollout_snapshots s
                LEFT JOIN worker_rollout_state w ON w.rollout_id = s.rollout_id
                WHERE s.status IN ({placeholders})
                ORDER BY s.created_at ASC
                """,
                abandoned_statuses,
            ).fetchall()

        results: list[tuple[SnapshotRecord, WorkerRolloutStateRecord | None]] = []
        for row in rows:
            snap = _row_to_record(row)
            w_state = _prefixed_worker_state(row)
            if w_state is not None:
                if w_state.manual_intervention_required:
                    continue
                next_retry_dt = _parse_utc_datetime(w_state.next_retry_at)
                if next_retry_dt is not None and next_retry_dt > now_dt:
                    continue
                lease_dt = _parse_utc_datetime(w_state.lease_expires_at)
                if w_state.processing_owner is not None and lease_dt is not None and lease_dt > now_dt:
                    continue
            results.append((snap, w_state))
        return results

    def get_worker_summary(self, *, now: datetime | None = None) -> dict[str, int]:
        """Return read-only counts of active expiring, due, uncertain, and manual-hold rollouts."""
        now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with self._connection() as conn:
            snap_rows = conn.execute(
                "SELECT status, requested_expiry_at FROM rollout_snapshots"
            ).fetchall()
            manual_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM worker_rollout_state WHERE manual_intervention_required = 1"
            ).fetchone()

        active_with_expiry = 0
        uncertain_count = 0
        rollback_failed_count = 0
        rollback_pending_count = 0
        for row in snap_rows:
            st = str(row["status"])
            if st == "ACTIVE" and row["requested_expiry_at"] is not None:
                active_with_expiry += 1
            elif st in ("APPLY_UNCERTAIN", "ROLLBACK_UNCERTAIN"):
                uncertain_count += 1
            elif st == "ROLLBACK_FAILED":
                rollback_failed_count += 1
            elif st == "ROLLBACK_PENDING":
                rollback_pending_count += 1

        due_expired = len(self.list_due_expired_rollouts(now=now_dt))
        abandoned = len(self.list_abandoned_rollouts(now=now_dt))
        return {
            "active_with_expiry_count": active_with_expiry,
            "due_expired_count": due_expired,
            "abandoned_recovery_count": abandoned,
            "uncertain_count": uncertain_count,
            "rollback_failed_count": rollback_failed_count,
            "rollback_pending_count": rollback_pending_count,
            "manual_intervention_count": int(manual_row["cnt"]) if manual_row else 0,
        }


def _row_to_worker_state(row: sqlite3.Row) -> WorkerRolloutStateRecord:
    return WorkerRolloutStateRecord(
        rollout_id=str(row["rollout_id"]),
        expiry_detected_at=row["expiry_detected_at"],
        retry_count=int(row["retry_count"] or 0),
        next_retry_at=row["next_retry_at"],
        manual_intervention_required=bool(row["manual_intervention_required"]),
        manual_intervention_reason=row["manual_intervention_reason"],
        last_worker_error=row["last_worker_error"],
        last_attempt_at=row["last_attempt_at"],
        processing_owner=row["processing_owner"],
        lease_expires_at=row["lease_expires_at"],
        updated_at=str(row["updated_at"]),
    )


def _prefixed_worker_state(row: sqlite3.Row) -> WorkerRolloutStateRecord | None:
    if row["w_rollout_id"] is None:
        return None
    return WorkerRolloutStateRecord(
        rollout_id=str(row["w_rollout_id"]),
        expiry_detected_at=row["w_expiry_detected_at"],
        retry_count=int(row["w_retry_count"] or 0),
        next_retry_at=row["w_next_retry_at"],
        manual_intervention_required=bool(row["w_manual_intervention_required"]),
        manual_intervention_reason=row["w_manual_intervention_reason"],
        last_worker_error=row["w_last_worker_error"],
        last_attempt_at=row["w_last_attempt_at"],
        processing_owner=row["w_processing_owner"],
        lease_expires_at=row["w_lease_expires_at"],
        updated_at=str(row["w_updated_at"]),
    )


def _row_get(row: sqlite3.Row, col: str, default: Any = None) -> Any:
    return row[col] if col in row.keys() else default


def _parse_roles_json(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return tuple(str(item) for item in parsed if isinstance(item, str))
    except Exception:
        pass
    return ()


def _row_to_change_request(row: sqlite3.Row) -> ChangeRequestRecord:
    preview_raw = row["preview_json"]
    verified_raw = _row_get(row, "identity_verified")
    return ChangeRequestRecord(
        request_id=str(row["request_id"]),
        project_id=int(row["project_id"]),
        environment_id=int(row["environment_id"]),
        feature_id=int(row["feature_id"]),
        feature_name=str(row["feature_name"]),
        tenant_id=str(row["tenant_id"]),
        desired_enabled=bool(row["desired_enabled"]),
        requested_expiry_at=row["requested_expiry_at"],
        requested_duration_seconds=(
            int(row["requested_duration_seconds"])
            if row["requested_duration_seconds"] is not None
            else None
        ),
        applied_at=row["applied_at"],
        reason=str(row["reason"]),
        requester_id=str(row["requester_id"]),
        status=str(row["status"]),
        rollout_id=row["rollout_id"],
        idempotency_key=row["idempotency_key"],
        preview_summary=json.loads(preview_raw) if preview_raw is not None else None,
        previewed_at=row["previewed_at"],
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        actor_type=_row_get(row, "actor_type"),
        actor_key=_row_get(row, "actor_key"),
        actor_subject=_row_get(row, "actor_subject"),
        actor_issuer=_row_get(row, "actor_issuer"),
        actor_roles=_parse_roles_json(_row_get(row, "actor_roles_json")),
        identity_verified=bool(verified_raw) if verified_raw is not None else False,
        authentication_method=_row_get(row, "authentication_method"),
    )


def _row_to_approval_decision(row: sqlite3.Row) -> ApprovalDecisionRecord:
    verified_raw = _row_get(row, "identity_verified")
    return ApprovalDecisionRecord(
        decision_id=str(row["decision_id"]),
        request_id=str(row["request_id"]),
        decision=str(row["decision"]),
        approver_id=str(row["approver_id"]),
        reason=str(row["reason"]),
        decided_at=str(row["decided_at"]),
        policy_self_approval_allowed=bool(row["policy_self_approval_allowed"]),
        actor_type=_row_get(row, "actor_type"),
        actor_key=_row_get(row, "actor_key"),
        actor_subject=_row_get(row, "actor_subject"),
        actor_issuer=_row_get(row, "actor_issuer"),
        actor_roles=_parse_roles_json(_row_get(row, "actor_roles_json")),
        identity_verified=bool(verified_raw) if verified_raw is not None else False,
        authentication_method=_row_get(row, "authentication_method"),
    )


def _row_to_audit_event(row: sqlite3.Row) -> AuditEventRecord:
    verified_raw = _row_get(row, "identity_verified")
    return AuditEventRecord(
        event_id=str(row["event_id"]),
        event_type=str(row["event_type"]),
        request_id=row["request_id"],
        rollout_id=row["rollout_id"],
        tenant_id=row["tenant_id"],
        feature_id=int(row["feature_id"]) if row["feature_id"] is not None else None,
        actor_id=row["actor_id"],
        outcome=str(row["outcome"]),
        details=json.loads(row["details_json"]),
        created_at=str(row["created_at"]),
        actor_type=_row_get(row, "actor_type"),
        actor_key=_row_get(row, "actor_key"),
        actor_subject=_row_get(row, "actor_subject"),
        actor_issuer=_row_get(row, "actor_issuer"),
        actor_roles=_parse_roles_json(_row_get(row, "actor_roles_json")),
        identity_verified=bool(verified_raw) if verified_raw is not None else False,
        authentication_method=_row_get(row, "authentication_method"),
        trigger_source=_row_get(row, "trigger_source"),
    )


def _row_to_record(row: sqlite3.Row) -> SnapshotRecord:
    override_raw = row["previous_segment_override_json"]
    return SnapshotRecord(
        rollout_id=str(row["rollout_id"]),
        project_id=int(row["project_id"]),
        environment_id=int(row["environment_id"]),
        feature_id=int(row["feature_id"]),
        tenant_id=str(row["tenant_id"]),
        previous_version_uuid=str(row["previous_version_uuid"]),
        previous_feature_states=json.loads(row["previous_feature_states_json"]),
        previous_segment_override=json.loads(override_raw) if override_raw is not None else None,
        segment_ownership=json.loads(row["segment_ownership_json"]),
        requested_expiry_at=row["requested_expiry_at"],
        created_at=str(row["created_at"]),
        status=str(row["status"]),
        applied_version_uuid=row["applied_version_uuid"],
        rollback_version_uuid=row["rollback_version_uuid"],
        target_segment_id=row["target_segment_id"],
        last_error=row["last_error"],
        updated_at=row["updated_at"],
        operation_phase=row["operation_phase"],
        rollback_attempts=int(row["rollback_attempts"] or 0),
        last_reconciled_at=row["last_reconciled_at"],
        control_tenant_id=row["control_tenant_id"],
        applied_at=row["applied_at"],
    )
