# ChangePilot

**Approval-gated, time-bounded, tenant-isolated feature-change control plane for Flagsmith Cloud.**

ChangePilot enforces a strict lifecycle around customer-specific feature flag changes so enabling a feature for one customer never accidentally toggles the environment default for all customers, leaves temporary trials enabled indefinitely, or loses the exact pre-change configuration during rollback.

```text
REQUEST → PREVIEW → APPROVE → APPLY → VERIFY → AUDIT → EXPIRE → RESTORE → VERIFY
```

---

## Problem Statement

Enabling a feature (such as `ai_assistant_enabled`) for a single customer in a shared Flagsmith environment carries three common operational risks:

1. **Blast-radius leaks:** Accidentally toggling the environment default or creating a broad/shadowed segment affects unrelated customers.
2. **Forgotten trials:** Temporary customer enablements remain active long after their intended window.
3. **Unsafe rollbacks:** Manual rollbacks blindly set a flag to `false` instead of restoring the exact prior state and verifying both target and control customers.

ChangePilot solves this with server-side RBAC, tenant-scoped authorization, read-only preflight checks, immutable pre-change snapshots, Flagsmith v2 feature-version publishing, independent target/control Flags API evaluation, and bounded expiry restoration.

---

## Key Features

- **Customer-Specific Targeting:** Creates or reuses an exact `tenant_id == <customer>` Flagsmith segment and checks for priority shadowing against higher-priority segments.
- **Flagsmith v2 Feature Versioning:** Captures the live feature version UUID and feature states before writing, publishes an atomic new version on apply, and restores the exact prior state on rollback/expiry.
- **Human-in-the-Loop Approval & Self-Approval Prevention:** Separates `REQUESTER`, `APPROVER`, and `OPERATOR` duties; blocks requesters from approving their own requests using canonical `issuer|subject` identity keys.
- **Tenant-Isolated OIDC + BFF Architecture:** Next.js App Router + Auth.js (OIDC with PKCE, state, nonce) validates identity claims server-side and forwards the bearer access token through a same-origin BFF to FastAPI (`RS256`/`ES256`/`PS256` JWKS verification).
- **Independent Target vs. Control Verification:** Evaluates both the target tenant (`acme-corp`) and a persisted control tenant (`northstar-ai`) via the Flagsmith Edge Flags API before apply, after apply, and after restoration.
- **Append-Only Audit Trail & Immutability Triggers:** SQLite triggers protect audit events, approval decisions, and core snapshot fields from mutation or deletion.

---

## Repository Structure

```text
ChangePilot/
├── backend/       # FastAPI control plane, Flagsmith v2 client, SQLite store, expiry worker
├── frontend/      # Next.js 16 dashboard, Auth.js OIDC integration, same-origin BFF
├── docs/          # Architecture, Flagsmith integration, security model, demo evidence
└── screenshots/   # Sanitized UI screenshots
```

---

## How Flagsmith Is Used

| Flagsmith Surface | Usage in ChangePilot |
|---|---|
| **Management API (`/api/v1/projects`, `/environments`)** | Validates `use_v2_feature_versioning=true` and ensures Flagsmith Change Requests do not conflict. |
| **Management API v2 (`feature-versions`, `featurestates`)** | Captures pre-rollout feature states, publishes new versioned segment overrides, and restores exact prior states. |
| **Management API (`segments`)** | Resolves or creates exact `EQUAL` `tenant_id` segments and detects priority-shadowing conflicts. |
| **Edge Flags API (`identities`)** | Independently evaluates target (`acme-corp`) and control (`northstar-ai`) identities after apply and after restoration. |

---

## Prerequisites

- **Python** 3.11+
- **Node.js** 20+ and **pnpm**
- **Flagsmith Cloud** project with **v2 Feature Versioning** enabled, a Management API Key, and a Server-side Environment Key (`ser.*`)
- **OIDC Provider** (e.g., Auth0, Keycloak, Okta) issuing HTTPS JWKS + RS256/ES256/PS256 JWT access tokens with `tenant_id`, `roles`, and `permissions` claims

---

## Backend Setup (`backend/`)

1. Navigate to `backend/` and install dependencies:
   ```bash
   cd backend
   python -m pip install -r requirements.txt
   ```
2. Copy `backend/.env.example` to `backend/.env` and fill in your Flagsmith & OIDC values (keep `CHANGEPILOT_WORKER_ENABLED=false` for controlled demos):
   ```env
   FLAGSMITH_MANAGEMENT_API_URL=https://api.flagsmith.com
   FLAGSMITH_FLAGS_API_URL=https://edge.api.flagsmith.com/api/v1
   FLAGSMITH_MANAGEMENT_API_KEY=<your-management-api-key>
   FLAGSMITH_ENVIRONMENT_KEY=ser.<your-server-side-env-key>
   FLAGSMITH_PROJECT_ID=<your-project-id>
   FLAGSMITH_ENVIRONMENT_API_KEY=<your-env-api-key>
   CHANGEPILOT_DB_PATH=./changepilot_demo.db
   CHANGEPILOT_AUTH_MODE=oidc
   CHANGEPILOT_AUTH_REQUIRED=true
   CHANGEPILOT_OIDC_ISSUER=https://<your-oidc-domain>/
   CHANGEPILOT_OIDC_AUDIENCE=https://changepilot-api
   CHANGEPILOT_OIDC_JWKS_URL=https://<your-oidc-domain>/.well-known/jwks.json
   CHANGEPILOT_OIDC_ALLOWED_ALGORITHMS=RS256
   CHANGEPILOT_WORKER_ENABLED=false
   ```
3. Start FastAPI on `127.0.0.1:8002`:
   ```bash
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8002
   ```

---

## Frontend Setup (`frontend/`)

1. Navigate to `frontend/` and install dependencies:
   ```bash
   cd frontend
   pnpm install
   ```
2. Copy `frontend/.env.example` to `frontend/.env.local` and configure:
   ```env
   AUTH_URL=http://localhost:3000
   AUTH_SECRET=<random-32-plus-char-secret>
   OIDC_ISSUER_URL=https://<your-oidc-domain>/
   OIDC_CLIENT_ID=<your-oidc-client-id>
   OIDC_CLIENT_SECRET=<your-oidc-client-secret>
   OIDC_AUDIENCE=https://changepilot-api
   CHANGEPILOT_API_BASE_URL=http://127.0.0.1:8002
   CHANGEPILOT_OIDC_TENANT_CLAIM=tenant_id
   CHANGEPILOT_OIDC_ROLES_CLAIM=roles
   CHANGEPILOT_OIDC_GROUPS_CLAIM=groups
   CHANGEPILOT_OIDC_PERMISSIONS_CLAIM=permissions
   ```
3. Start Next.js on `http://localhost:3000`:
   ```bash
   pnpm dev --port 3000
   ```

---

## Running Tests

- **Backend (`backend/`):**
  ```bash
  python -m pytest tests -q -p no:cacheprovider -k "not test_scheduler_graceful_shutdown_waits_for_inflight_rollback"
  ```
- **Frontend (`frontend/`):**
  ```bash
  pnpm test
  npx tsc --noEmit
  ```

---

## Documentation

- [Architecture](docs/architecture.md)
- [Flagsmith Integration](docs/flagsmith-integration.md)
- [Security & Tenant Isolation](docs/security.md)
- [Verified Demo Evidence](docs/demo-evidence.md)

---

## Known Limitations

- **Single-host SQLite:** Persistence and worker leases use local SQLite + WAL; multi-replica production deployments would require shared transactional storage.
- **No JTI replay cache:** Access tokens are validated for RS256 signature, issuer, audience, and expiry, but `jti` replay tracking is not implemented (use short-lived tokens).
- **Flagsmith compare-and-swap:** Flagsmith v2 version publishing does not provide an atomic server-side `If-Match` ETag; ChangePilot mitigates this by re-checking the live version UUID immediately before publishing.
- **OIDC browser login:** End-to-end browser sign-in requires a configured OIDC application authorized for the target API audience (`https://changepilot-api`).
