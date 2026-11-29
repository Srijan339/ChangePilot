# ChangePilot Architecture

ChangePilot separates browser authentication, server-side BFF request proxying, approval-gated change orchestration, Flagsmith Cloud execution, and SQLite durability.

```mermaid
flowchart LR
    U["Browser User"] -->|"Auth Code + PKCE"| IDP["OIDC Provider (Auth0 / IdP)"]
    U -->|"Same-Origin Session Cookie"| FE["Next.js Frontend + Auth.js BFF (:3000)"]
    FE -->|"Bearer RS256 Access Token"| BE["FastAPI Control Plane (:8002)"]
    BE -->|"Snapshots, Approvals, Audit"| DB[("SQLite + WAL")]
    BE -->|"v2 Feature Versions & Segments"| FS_MGMT["Flagsmith Management API"]
    BE -->|"Target & Control Evaluation"| FS_EDGE["Flagsmith Edge Flags API"]
    W["Expiry & Recovery Worker (Disabled by Default)"] --> DB
    W --> FS_MGMT
    W --> FS_EDGE
```

## Lifecycle

1. **REQUEST:** A tenant `REQUESTER` submits a time-bounded change request (`tenant_id`, `feature_name`, `desired_enabled`, `requested_duration_seconds`, `reason`).
2. **PREVIEW:** Read-only preflight validates Flagsmith v2 versioning, segment ownership, priority shadowing, and baseline target/control evaluations.
3. **APPROVE:** A separate `APPROVER` records an immutable approval decision. Self-approval is blocked by comparing canonical `issuer|subject` actor keys.
4. **APPLY:** An `OPERATOR` triggers execution. ChangePilot captures an immutable pre-change snapshot, resolves/creates the exact `tenant_id` segment, and publishes a new Flagsmith v2 feature version.
5. **VERIFY:** ChangePilot queries Flagsmith Management API and Edge Flags API independently for both target (`acme-corp`) and control (`northstar-ai`) tenants.
6. **AUDIT:** Every transition writes an append-only row to `audit_events` (protected by SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers).
7. **EXPIRE & RESTORE:** After `requested_expiry_at`, either a one-shot `POST /api/v1/worker/run-once` or the expiry worker detects expiry, checks for external Flagsmith modifications, restores the exact pre-change snapshot, and re-verifies both target and control evaluations.
