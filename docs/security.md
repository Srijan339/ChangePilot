# Security & Tenant Isolation

## 1. Authentication & JWT Verification
- **Frontend (`frontend/auth.ts`, `frontend/lib/auth-config.ts`):** Auth.js v5 OIDC with `pkce`, `state`, `nonce`, `idToken: true`, and `httpOnly` encrypted session cookies. Browser JavaScript never receives raw OIDC access tokens or Flagsmith keys.
- **BFF (`frontend/app/api/change-pilot/[...segments]/route.ts`):** Enforces same-origin `Origin` and `Sec-Fetch-Site: same-origin` checks, allowlists valid backend routes, and injects the user's verified `tenantScope` into requests.
- **Backend (`backend/app/security/jwt_verifier.py`):** Verifies forwarded JWTs using bounded HTTPS JWKS (`RS256`, `ES256`, `PS256` only; rejects `alg=none`, `HS*`, and RSA keys < 2048 bits), exact `iss`, `aud`, `exp`, `nbf`, and `sub`.

## 2. RBAC & Tenant Isolation
| Role | Auto-Granted Permissions | Scope |
|---|---|---|
| `REQUESTER` | `TENANT_READ`, `TENANT_REQUEST_CREATE` | Own `tenant_id` only |
| `APPROVER` | `TENANT_READ`, `TENANT_APPROVE` | Own `tenant_id` only (cannot self-approve) |
| `OPERATOR` | `TENANT_READ`, `TENANT_OPERATE` | Own `tenant_id` only |
| `ADMIN` | `TENANT_READ` | Own `tenant_id` only |

Elevated system/cross-tenant permissions (`CROSS_TENANT_READ`, `SYSTEM_WORKER_RUN`, `SYSTEM_WORKER_STATUS`) are never auto-granted by role and require explicit policy mapping.

## 3. Database Integrity & Secret Masking
- SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers enforce append-only `audit_events`, immutable `approval_decisions`, and immutable snapshot baselines.
- Error responses and persisted records pass through secret masking (`mask_text_secrets`, `mask_data_secrets`) to prevent credential leakage.
