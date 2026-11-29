"""Polling scheduler and graceful lifecycle controller for ChangePilot expiry worker."""

from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import datetime
from typing import Any, Callable

from app.config import Settings, mask_data_secrets, mask_text_secrets
from app.flagsmith_client import FlagsmithClient
from app.security import Principal
from app.store import SnapshotStore, SnapshotStoreError, utc_now_iso
from app.worker.expiry_worker import ExpiryWorker

logger = logging.getLogger(__name__)


class ExpiryScheduler:
    """Thread-safe polling scheduler with graceful shutdown and single-flight cycles."""

    def __init__(
        self,
        settings: Settings,
        store: SnapshotStore,
        *,
        client_factory: Callable[[Settings], FlagsmithClient] | None = None,
        worker: ExpiryWorker | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._worker = worker or ExpiryWorker(
            settings,
            store,
            client_factory=client_factory,
        )
        self._stop_event = threading.Event()
        self._cycle_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._thread: threading.Thread | None = None

        self._running = False
        self._in_progress = False
        self._started_at: str | None = None
        self._stopped_at: str | None = None
        self._last_run_at: str | None = None
        self._last_run_summary: dict[str, Any] | None = None
        self._total_cycles = 0
        self._total_rollbacks_succeeded = 0
        self._total_failures = 0
        self._last_error: str | None = None

    @property
    def worker(self) -> ExpiryWorker:
        return self._worker

    @property
    def running(self) -> bool:
        with self._state_lock:
            return self._running

    def _mask(self, text: str) -> str:
        secrets = (
            self._settings.flagsmith_management_api_key,
            self._settings.flagsmith_environment_key,
            self._settings.operator_token,
            self._settings.flagsmith_environment_api_key,
        )
        return mask_text_secrets(text, secrets)

    def start(self) -> None:
        """Start the background expiry polling thread idempotently."""
        with self._state_lock:
            if self._running and self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._running = True
            self._started_at = utc_now_iso()
            self._stopped_at = None
            self._thread = threading.Thread(
                target=self._poll_loop,
                name="changepilot-expiry-worker",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 10.0) -> bool:
        """Signal graceful shutdown and wait for any active cycle to finish cleanly."""
        self._stop_event.set()
        with self._state_lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        stopped_cleanly = thread is None or not thread.is_alive()
        with self._state_lock:
            self._running = not stopped_cleanly
            if stopped_cleanly:
                self._stopped_at = utc_now_iso()
                self._thread = None
        return stopped_cleanly

    def _poll_loop(self) -> None:
        logger.info(
            "Expiry worker polling loop started (poll_seconds=%s owner_id=%s)",
            self._settings.expiry_poll_seconds,
            self._worker.owner_id,
        )
        try:
            while not self._stop_event.is_set():
                try:
                    self.run_once(trigger_source="expiry_worker")
                except Exception as exc:
                    masked = self._mask(f"{type(exc).__name__}: {exc}")
                    logger.error("Unhandled error in expiry worker cycle: %s", masked)
                    with self._state_lock:
                        self._last_error = masked
                        self._total_failures += 1
                if self._stop_event.wait(timeout=float(self._settings.expiry_poll_seconds)):
                    break
        finally:
            with self._state_lock:
                self._running = False
                self._stopped_at = utc_now_iso()
            logger.info("Expiry worker polling loop exited cleanly.")

    def run_once(
        self,
        *,
        now: datetime | None = None,
        control_tenant_id: str | None = None,
        principal: Principal | None = None,
        actor_id: str | None = None,
        trigger_source: str = "expiry_worker",
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Run one synchronous bounded recovery + expiry rollback cycle under single-flight lock."""
        with self._cycle_lock:
            with self._state_lock:
                self._in_progress = True
            try:
                summary = self._worker.run_once(
                    now=now,
                    control_tenant_id=control_tenant_id,
                    principal=principal,
                    actor_id=actor_id,
                    trigger_source=trigger_source,
                    auth_method=auth_method,
                )
                with self._state_lock:
                    self._last_run_at = str(summary["ran_at"])
                    self._last_run_summary = summary
                    self._total_cycles += 1
                    self._total_rollbacks_succeeded += int(summary.get("succeeded_count", 0))
                    self._total_failures += int(summary.get("failed_count", 0)) + int(
                        summary.get("db_error_count", 0)
                    )
                    self._last_error = summary.get("error")
                return summary
            finally:
                with self._state_lock:
                    self._in_progress = False

    def get_status(self) -> dict[str, Any]:
        """Return sanitized worker runtime metrics, retry/pending counts, and configuration."""
        try:
            db_summary = self._store.get_worker_summary()
            db_error = None
        except (sqlite3.Error, SnapshotStoreError) as exc:
            db_summary = {
                "active_with_expiry_count": 0,
                "due_expired_count": 0,
                "abandoned_recovery_count": 0,
                "uncertain_count": 0,
                "rollback_failed_count": 0,
                "rollback_pending_count": 0,
                "manual_intervention_count": 0,
            }
            db_error = self._mask(f"{type(exc).__name__}: {exc}")

        with self._state_lock:
            last_error = self._last_error or db_error
            if last_error is not None:
                last_error = self._mask(last_error)
            safe_run_summary = mask_data_secrets(
                self._last_run_summary,
                (
                    self._settings.flagsmith_management_api_key,
                    self._settings.flagsmith_environment_key,
                    self._settings.operator_token,
                    self._settings.dev_auth_token,
                    self._settings.flagsmith_environment_api_key,
                ),
            )
            return {
                "enabled": self._settings.worker_enabled,
                "running": self._running,
                "in_progress": self._in_progress,
                "owner_id": self._worker.owner_id,
                "poll_seconds": self._settings.expiry_poll_seconds,
                "max_retries": self._settings.worker_max_retries,
                "retry_base_seconds": self._settings.worker_retry_base_seconds,
                "retry_max_seconds": self._settings.worker_retry_max_seconds,
                "lease_seconds": self._settings.worker_lease_seconds,
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "last_run_at": self._last_run_at,
                "total_cycles": self._total_cycles,
                "total_rollbacks_succeeded": self._total_rollbacks_succeeded,
                "total_failures": self._total_failures,
                "last_error": last_error,
                "last_run_summary": safe_run_summary,
                **db_summary,
            }
