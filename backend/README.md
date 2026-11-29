# ChangePilot Control Plane

Approval-gated, customer-specific feature-flag rollout control plane for **Flagsmith v2** environments.

## Core Lifecycle

```text
REQUEST → PREVIEW → APPROVE → APPLY → VERIFY → AUDIT → EXPIRE → RESTORE → VERIFY
```

- **Exact customer isolation:** Targets `tenant_id EQUAL <tenant_id>` segments exclusively; never alters the environment default flag state or uses identity override shortcuts.
- **Conservative priority-shadowing & REGEX protection:** Blocks rollouts when higher-priority or equal-priority segment overrides could shadow the customer segment (`ALL`, `ANY`, `NONE`, unknown properties, and `REGEX` treated conservatively as `INDETERMINATE`).
- **Pre-change snapshots & dual verification:** Persists full v2 `feature_states` snapshots in SQLite before writes, checks live Flagsmith version UUIDs immediately before publishing, and independently verifies both target and control customers via Flagsmith Flags API (`transient=True`).
- **Apply-relative expiry & crash recovery:** Measures duration-based expiries from successful rollout activation, restores exact pre-change baseline via `ExpiryWorker` and `StartupRecoveryService` leases/backoff, and refuses blind overwrites when external Flagsmith modifications are detected.
- **Append-only audit trail & secret protection:** Protects `audit_events` and `approval_decisions` with SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers and masks API keys/tokens across HTTP errors, logs, and database persistence.

## Project Layout

```text
changepilot/
├── app/
│   ├── api/            # FastAPI route handlers (health, requests, approvals, rollouts, worker, audit)
│   ├── schemas/        # Pydantic v2 request/response schemas
│   ├── services/       # Request, approval, and rollout orchestration services
│   ├── worker/         # ExpiryWorker, ExpiryScheduler, StartupRecoveryService
│   ├── baseline.py     # Read-only Flags API baseline checks
│   ├── config.py       # Settings loader & secret masking helpers
│   ├── dependencies.py # Shared-operator-token auth & FastAPI DI
│   ├── flagsmith_client.py
│   ├── main.py         # FastAPI app factory & sanitized exception handlers
│   ├── rollout.py      # Locked v2 rollout & rollback state machine
│   ├── snapshot.py     # Read-only pre-change snapshot capture
│   └── store.py        # Transactional SQLite persistence & immutability triggers
├── scripts/            # Read-only connectivity, baseline, and preflight CLI scripts
├── tests/              # Isolated unit & FastAPI integration suite (mocked Flagsmith transports)
├── .env.example        # Safe configuration template (no real credentials)
├── .gitignore
└── requirements.txt
```

## Local Setup

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Copy `.env.example` to `.env` and populate your own credentials (generate a strong random value for `CHANGEPILOT_OPERATOR_TOKEN`; never reuse placeholder values or commit `.env`):
   ```bash
   cp .env.example .env
   ```
3. Run the isolated mocked test suite:
   ```bash
   python -m pytest tests -v -p no:cacheprovider
   ```
4. Run the API server locally (`CHANGEPILOT_WORKER_ENABLED=false` by default):
   ```bash
   uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
   ```
