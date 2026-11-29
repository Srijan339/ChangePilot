import { beforeEach, describe, expect, it, vi } from "vitest"
import {
  applyRequest,
  createRequest,
  DashboardApiError,
  decideRequest,
  getAuditEvents,
  getRequest,
  getRequests,
  getRollout,
  getRollouts,
  loadDashboardData,
  previewRequest,
  rollbackRollout,
  verifyRollout,
} from "@/lib/change-pilot-dashboard-api"
import { hasPermission, hasRoleAndPermission, isPendingApproval, runExclusiveAction, type DashboardIdentity } from "@/lib/change-pilot-dashboard-model"
import { isVerified, mapRollout } from "@/lib/change-pilot-mappers"
import type {
  AuditEventResponse,
  ChangeRequestCreate,
  ChangeRequestResponse,
  RolloutExecutionResponse,
  RolloutResponse,
  RolloutVerificationResponse,
} from "@/lib/change-pilot-types"

const request: ChangeRequestResponse = {
  request_id: "request-123",
  project_id: 1,
  environment_id: 2,
  feature_id: 3,
  feature_name: "Example feature",
  tenant_id: "tenant-from-session",
  desired_enabled: true,
  requested_expiry_at: "2027-01-01T00:00:00+00:00",
  reason: "A scoped customer request",
  requester_id: "person-1",
  actor_roles: ["REQUESTER"],
  identity_verified: true,
  status: "PENDING_APPROVAL",
  created_at: "2026-11-29T10:00:00+00:00",
  updated_at: "2026-11-29T10:00:00+00:00",
  approval_decision: null,
}

const rollout: RolloutResponse = {
  rollout_id: "rollout-123",
  request_id: request.request_id,
  project_id: 1,
  environment_id: 2,
  feature_id: 3,
  tenant_id: request.tenant_id,
  status: "ACTIVE",
  previous_version_uuid: "previous-version",
  rollback_attempts: 0,
  requested_expiry_at: request.requested_expiry_at,
  applied_at: "2026-11-29T10:10:00+00:00",
  created_at: "2026-11-29T10:00:00+00:00",
  segment_ownership: {},
}

const verification: RolloutVerificationResponse = {
  rollout_id: rollout.rollout_id,
  status: "ACTIVE",
  verified: true,
  management_verified: true,
  target_evaluation: {
    role: "target",
    tenant_id: "tenant-from-session",
    expected_enabled: true,
    actual_enabled: true,
    matches_expected: true,
  },
  control_evaluation: {
    role: "control",
    tenant_id: "control-from-backend",
    expected_enabled: false,
    actual_enabled: false,
    matches_expected: true,
  },
  details: {},
}

const execution: RolloutExecutionResponse = { rollout, verification }

const auditEvent: AuditEventResponse = {
  event_id: "event-1",
  event_type: "REQUEST_CREATED",
  request_id: request.request_id,
  rollout_id: null,
  tenant_id: request.tenant_id,
  feature_id: request.feature_id,
  actor_id: "person-1",
  actor_roles: ["REQUESTER"],
  identity_verified: true,
  outcome: "SUCCESS",
  details: {},
  created_at: "2026-11-29T10:00:00+00:00",
}

function jsonResponse(body: unknown, status = 200): Response {
  return Response.json(body, { status })
}

function jsonCall(index = 0): { url: string; init: RequestInit } {
  const [url, init] = vi.mocked(fetch).mock.calls[index]
  return { url: String(url), init: init ?? {} }
}

beforeEach(() => {
  vi.restoreAllMocks()
  vi.stubGlobal("fetch", vi.fn())
})

describe("dashboard API integration through same-origin BFF", () => {
  it("loads request, rollout, and audit data from real BFF resources", async () => {
    vi.mocked(fetch)
      .mockResolvedValueOnce(jsonResponse([request]))
      .mockResolvedValueOnce(jsonResponse([rollout]))
      .mockResolvedValueOnce(jsonResponse([auditEvent]))

    const data = await loadDashboardData()
    expect(data).toEqual({ requests: [request], rollouts: [rollout], auditEvents: [auditEvent] })
    expect(vi.mocked(fetch).mock.calls.map(([url]) => String(url))).toEqual([
      "/api/change-pilot/requests?limit=500",
      "/api/change-pilot/rollouts",
      "/api/change-pilot/audit?limit=200",
    ])
    expect(vi.mocked(fetch).mock.calls.every(([, init]) => new Headers(init?.headers).has("authorization") === false)).toBe(true)
  })

  it("shows a genuine empty request list without substituting sample entries", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse([]))
    expect(await getRequests()).toEqual([])
  })

  it("surfaces backend unavailability without exposing transport details or demo data", async () => {
    vi.mocked(fetch).mockRejectedValueOnce(new Error("provider-secret at https://internal.example.invalid"))
    await expect(loadDashboardData()).rejects.toMatchObject({
      name: "DashboardApiError",
      status: 502,
      message: "ChangePilot is temporarily unavailable.",
    })
  })

  it("allows a safe read retry after a transient failure without substituting sample records", async () => {
    vi.mocked(fetch)
      .mockRejectedValueOnce(new Error("temporary network details"))
      .mockResolvedValueOnce(jsonResponse([request]))
    await expect(getRequests()).rejects.toMatchObject({ status: 502, code: "BACKEND_UNAVAILABLE" })
    await expect(getRequests()).resolves.toEqual([request])
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(2)
  })

  it("preserves authentication-expired and unauthorized responses as safe typed errors", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse({ error: { code: "UNAUTHENTICATED", message: "Sign in is required." } }, 401))
    await expect(getRequests()).rejects.toMatchObject({ status: 401, code: "UNAUTHENTICATED" })
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse({ error: { code: "UPSTREAM_FORBIDDEN", message: "You are not authorized for this ChangePilot action." } }, 403))
    await expect(getRequests()).rejects.toMatchObject({ status: 403, code: "UPSTREAM_FORBIDDEN" })
  })

  it("keeps tenant identity out of client-supplied scope and request bodies", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse(request, 201))
    const payload: ChangeRequestCreate = {
      feature_name: "Example feature",
      desired_enabled: true,
      requested_expiry_at: "2027-01-01T00:00:00+00:00",
      reason: "A scoped customer request",
    }
    await createRequest(payload)
    const { url, init } = jsonCall()
    expect(url).toBe("/api/change-pilot/requests")
    expect(JSON.parse(String(init.body))).toEqual(payload)
    expect(JSON.stringify(JSON.parse(String(init.body)))).not.toContain("tenant-from-session")
    expect(url).not.toContain("tenant_id")
    expect(new Headers(init.headers).has("authorization")).toBe(false)
  })

  it("retrieves request detail through the scoped BFF route", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse(request))
    expect(await getRequest(request.request_id)).toEqual(request)
    expect(jsonCall().url).toBe("/api/change-pilot/requests/request-123")
  })

  it("creates and previews a persisted request using the actual preview endpoint", async () => {
    const preview = {
      request_id: request.request_id,
      tenant_id: request.tenant_id,
      feature_id: request.feature_id,
      feature_name: request.feature_name,
      desired_enabled: true,
      live_version_uuid: "live",
      use_v2_feature_versioning: true,
      change_requests_enabled: true,
      environment_default_enabled: false,
      target_segment_exists: true,
      target_segment_id: 20,
      target_segment_name: "tenant segment",
      existing_target_override_enabled: null,
      target_baseline_enabled: false,
      control_tenant_id: "control-from-backend",
      control_baseline_enabled: false,
      can_apply: true,
      warnings: [],
      blocking_reasons: [],
      previewed_at: "2026-11-29T10:00:00+00:00",
    }
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse(preview))
    expect(await previewRequest(request.request_id)).toEqual(preview)
    expect(jsonCall().url).toBe("/api/change-pilot/requests/request-123/preview")
    expect(jsonCall().init.body).toBe("{}")
  })

  it.each(["approve", "reject"] as const)("posts an approval decision (%s) with the required reason", async (decision) => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse(request))
    await decideRequest(request.request_id, decision, "Reviewed against policy")
    const { url, init } = jsonCall()
    expect(url).toBe(`/api/change-pilot/requests/request-123/${decision}`)
    expect(JSON.parse(String(init.body))).toEqual({ reason: "Reviewed against policy" })
  })

  it("applies only through the persisted request route and keeps verification distinct", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse(execution))
    const result = await applyRequest(request.request_id)
    expect(result.verification.verified).toBe(true)
    expect(jsonCall().url).toBe("/api/change-pilot/requests/request-123/apply")
  })

  it("reads rollout lists and details without adding a client-selected tenant", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse([rollout])).mockResolvedValueOnce(jsonResponse(rollout))
    expect(await getRollouts()).toEqual([rollout])
    expect(await getRollout(rollout.rollout_id)).toEqual(rollout)
    expect(jsonCall(0).url).toBe("/api/change-pilot/rollouts")
    expect(jsonCall(1).url).toBe("/api/change-pilot/rollouts/rollout-123")
  })

  it("records verification as the backend returned it", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse(verification))
    expect(await verifyRollout(rollout.rollout_id)).toEqual(verification)
    expect(jsonCall().url).toBe("/api/change-pilot/rollouts/rollout-123/verify")
  })

  it("requires explicit rollback confirmation and preserves uncertain restoration evidence", async () => {
    const uncertain: RolloutExecutionResponse = {
      rollout: { ...rollout, status: "ROLLBACK_UNCERTAIN" },
      verification: { ...verification, status: "ROLLBACK_UNCERTAIN", verified: false, management_verified: false },
    }
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse(uncertain))
    expect(await rollbackRollout(rollout.rollout_id, "Restore previous state")).toEqual(uncertain)
    expect(jsonCall().url).toBe("/api/change-pilot/rollouts/rollout-123/rollback")
    expect(JSON.parse(String(jsonCall().init.body))).toEqual({ reason: "Restore previous state", confirm_rollback: true })
    expect(mapRollout(uncertain.rollout).displayState).toBe("Rollback uncertain")
    expect(isVerified(uncertain.verification)).toBe(false)
  })

  it("completes a mocked apply-to-manual-restoration API journey with persisted expiry", async () => {
    const approved = { ...request, status: "APPROVED" as const }
    const restored = {
      ...verification,
      status: "ROLLED_BACK",
      verified: true,
      target_evaluation: {
        ...verification.target_evaluation,
        expected_enabled: false,
        actual_enabled: false,
        matches_expected: true,
      },
    }
    vi.mocked(fetch)
      .mockResolvedValueOnce(jsonResponse(request, 201)) // create
      .mockResolvedValueOnce(jsonResponse({ request_id: request.request_id })) // preview
      .mockResolvedValueOnce(jsonResponse(approved)) // approval
      .mockResolvedValueOnce(jsonResponse(execution)) // apply + verification evidence
      .mockResolvedValueOnce(jsonResponse(rollout)) // rollout detail / expiry state
      .mockResolvedValueOnce(jsonResponse(verification)) // explicit live verification
      .mockResolvedValueOnce(jsonResponse([auditEvent])) // audit evidence
      .mockResolvedValueOnce(jsonResponse({ ...execution, rollout: { ...rollout, status: "ROLLED_BACK" }, verification: restored }))
      .mockResolvedValueOnce(jsonResponse(restored)) // post-restoration verification

    const created = await createRequest({
      feature_name: request.feature_name,
      desired_enabled: true,
      requested_expiry_at: "2027-01-01T00:00:00+00:00",
      reason: request.reason,
    })
    await previewRequest(created.request_id)
    const decision = await decideRequest(created.request_id, "approve", "Reviewed and approved")
    expect(decision.status).toBe("APPROVED")
    const applied = await applyRequest(decision.request_id)
    expect(isVerified(applied.verification)).toBe(true)
    const activeRollout = await getRollout(applied.rollout.rollout_id)
    expect(activeRollout.requested_expiry_at).toBe(request.requested_expiry_at)
    expect(isVerified(await verifyRollout(activeRollout.rollout_id))).toBe(true)
    expect((await getAuditEvents())[0]).toEqual(auditEvent)
    const restoration = await rollbackRollout(activeRollout.rollout_id, "Expiry restoration")
    expect(restoration.rollout.status).toBe("ROLLED_BACK")
    expect(isVerified(await verifyRollout(activeRollout.rollout_id))).toBe(true)

    expect(vi.mocked(fetch).mock.calls.map(([url]) => String(url))).toEqual([
      "/api/change-pilot/requests",
      "/api/change-pilot/requests/request-123/preview",
      "/api/change-pilot/requests/request-123/approve",
      "/api/change-pilot/requests/request-123/apply",
      "/api/change-pilot/rollouts/rollout-123",
      "/api/change-pilot/rollouts/rollout-123/verify",
      "/api/change-pilot/audit?limit=200",
      "/api/change-pilot/rollouts/rollout-123/rollback",
      "/api/change-pilot/rollouts/rollout-123/verify",
    ])
    expect(JSON.parse(String(vi.mocked(fetch).mock.calls[2][1]?.body))).toEqual({ reason: "Reviewed and approved" })
    expect(JSON.parse(String(vi.mocked(fetch).mock.calls[7][1]?.body))).toEqual({
      reason: "Expiry restoration",
      confirm_rollback: true,
    })
  })

  it("reads backend audit history and displays only persisted event fields", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse([auditEvent]))
    expect(await getAuditEvents()).toEqual([auditEvent])
    expect(jsonCall().url).toBe("/api/change-pilot/audit?limit=200")
  })

  it("gates UI actions on explicit permissions without treating ADMIN as unrestricted", () => {
    const identity: DashboardIdentity = { id: "user", tenantScope: "tenant-a", roles: ["ADMIN"], permissions: ["TENANT_READ", "TENANT_OPERATE", "TENANT_APPROVE", "CROSS_TENANT_READ"] }
    expect(hasPermission(identity, "TENANT_READ")).toBe(true)
    expect(hasRoleAndPermission(identity, "OPERATOR", "TENANT_OPERATE")).toBe(false)
    expect(hasRoleAndPermission(identity, "APPROVER", "TENANT_APPROVE")).toBe(false)
    expect(hasPermission(identity, "CROSS_TENANT_READ")).toBe(true)
    expect(hasRoleAndPermission({ ...identity, roles: ["OPERATOR"] }, "OPERATOR", "TENANT_OPERATE")).toBe(true)
    expect(isPendingApproval(request)).toBe(true)
  })

  it("prevents duplicate concurrent actions until the first call settles", async () => {
    const lock = { current: false }
    let release: () => void = () => {}
    const firstAction = vi.fn(() => new Promise<void>((resolve) => { release = resolve }))
    const first = runExclusiveAction(lock, firstAction)
    const secondAction = vi.fn(async () => "duplicate")
    const second = await runExclusiveAction(lock, secondAction)
    expect(second.started).toBe(false)
    expect(secondAction).not.toHaveBeenCalled()
    release()
    expect(await first).toEqual({ started: true, value: undefined })
    expect(lock.current).toBe(false)
  })

  it("does not expose mocked bearer tokens or credentials in browser request headers", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(jsonResponse([request]))
    await getRequests()
    const init = jsonCall().init
    const headers = new Headers(init.headers)
    expect(headers.has("authorization")).toBe(false)
    expect(headers.get("cookie")).toBeNull()
    expect(jsonCall().url).toMatch(/^\/api\/change-pilot\//)
  })
})
