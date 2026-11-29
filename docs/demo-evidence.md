# Verified Demo Evidence

## 1. Controlled Live Flagsmith Demonstration (Stage 8B)

Executed against Flagsmith Cloud with `CHANGEPILOT_WORKER_ENABLED=false` and a temporary SQLite database:

- **Project:** `ChangePilot` (ID: `56933`)
- **Environment:** `Development` (ID: `121804`, `use_v2_feature_versioning: true`)
- **Feature:** `ai_assistant_enabled` (ID: `308080`)
- **Request ID:** `a1e12531-f82c-4b5d-a7cb-d2f24ad5f373` (`requested_duration_seconds: 300`)
- **Approval ID:** `761438f3-10b4-47e9-93c1-5d971f8a999a`
- **Rollout ID:** `cp-5fc90c5c37ef453f`

### Independent Edge Flags API Evaluations

| Identity | Preflight Baseline | After Apply (`9c08c2a9...`) | After 5-Min Expiry Restore (`b2ddaf88...`) |
|---|---|---|---|
| `acme-corp` (target) | `false` | `true` | `false` |
| `northstar-ai` (control) | `false` | `false` | `false` |
| `globex-unrelated` | — | `false` | `false` |

### Lifecycle Evidence
- **Apply:** Snapshot captured (`1b0bfcaa...`), segment `1208896` (`changepilot-tenant-acme-corp`) targeted, Management API + Flags API verified (`verified: true`).
- **Expiry Restoration:** Processed via authenticated one-shot `POST /api/v1/worker/run-once` after the 5-minute TTL elapsed; exact original environment-default state restored (`1` live feature state, `enabled: false`, `0` remaining overrides).
- **Audit Trail:** 12 immutable audit events recorded (`REQUEST_CREATED` → `REQUEST_PREVIEWED` → `REQUEST_APPROVED` → `SNAPSHOT_CAPTURED` → `ROLLOUT_APPLY_ATTEMPTED` → `ROLLOUT_APPLIED` → `ROLLOUT_VERIFIED` → `EXPIRY_DETECTED` → `EXPIRY_ROLLBACK_STARTED` → `EXPIRY_ROLLBACK_SUCCEEDED` → `RESTORATION_VERIFIED` ×2).

## 2. Frontend OIDC Sign-In Screen
See [signin-screen.png](../screenshots/signin-screen.png) for the verified Next.js sign-in screen (`http://localhost:3000/`) initiating the PKCE Auth0 OIDC redirect.
