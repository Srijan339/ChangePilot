# Flagsmith Integration

ChangePilot integrates exclusively through official Flagsmith APIs:

## 1. Management API (`FLAGSMITH_MANAGEMENT_API_URL`)
- **Project & Environment Discovery:** `GET /api/v1/projects/{project_id}/` and `GET /api/v1/environments/{env_api_key}/` verify `use_v2_feature_versioning == true` and ensure Change Requests do not conflict.
- **Exact Tenant Segment Targeting:** Creates or reuses a segment with a single `EQUAL` rule on trait `tenant_id == <tenant_id>`. Broad/REGEX segments are never silently reused, and higher-priority segments are checked for shadowing before apply.
- **v2 Feature Versioning:**
  - Captures the current live `version_uuid` and `featurestates` before any write.
  - Publishes a new feature version with the customer segment override while leaving the environment default unchanged.
  - On rollback or expiry, restores the exact captured `previous_feature_states` into a new published version (never blindly toggling to `false`).

## 2. Edge Flags API (`FLAGSMITH_FLAGS_API_URL`)
- Uses a server-side Environment Key (`ser.*`, backend-only) to evaluate `POST /api/v1/identities/` for:
  - **Target tenant** (`acme-corp` with trait `{"tenant_id": "acme-corp"}`)
  - **Control tenant** (`northstar-ai` with trait `{"tenant_id": "northstar-ai"}`)
- Verification succeeds only when Management API state, target evaluation, and control evaluation all match expectations.
