import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("server-only", () => ({}))
vi.mock("@/auth", () => ({ auth: vi.fn() }))
vi.mock("next-auth/jwt", () => ({ getToken: vi.fn() }))

import { auth } from "@/auth"
import { getToken } from "next-auth/jwt"
import { DELETE, GET, POST, PUT } from "@/app/api/change-pilot/[...segments]/route"
import {
  isSafeResourceId,
  resolveBackendOperation,
} from "@/lib/change-pilot-api"
import { loadAuthEnvironment } from "@/lib/auth-config"
import { validateOidcIdentity } from "@/lib/auth-claims"
import { isVerified, mapAuditEvent, mapRollout, mapRolloutExecution } from "@/lib/change-pilot-mappers"
import type {
  AuditEventResponse,
  RolloutExecutionResponse,
  RolloutResponse,
  RolloutVerificationResponse,
} from "@/lib/change-pilot-types"

const mockedAuth = vi.mocked(auth)
const mockedGetToken = vi.mocked(getToken)
const accessToken = "mock-server-held-access-token-secret"

function setValidEnvironment() {
  process.env.AUTH_SECRET = "S".repeat(48)
  process.env.AUTH_URL = "http://localhost:3000"
  process.env.OIDC_ISSUER_URL = "https://issuer.example.invalid"
  process.env.OIDC_CLIENT_ID = "changepilot-test-client"
  process.env.OIDC_CLIENT_SECRET = "test-client-secret-value"
  process.env.CHANGEPILOT_API_BASE_URL = "http://127.0.0.1:8000"
  process.env.CHANGEPILOT_OIDC_TENANT_CLAIM = "tenant_id"
  process.env.CHANGEPILOT_OIDC_ROLES_CLAIM = "roles"
  process.env.CHANGEPILOT_OIDC_GROUPS_CLAIM = "groups"
  process.env.CHANGEPILOT_OIDC_PERMISSIONS_CLAIM = "permissions"
  process.env.CHANGEPILOT_OIDC_ROLE_MAPPING = "{}"
  process.env.CHANGEPILOT_OIDC_PERMISSION_MAPPING = "{}"
}

function setValidSession(permissions = ["TENANT_READ", "TENANT_REQUEST_CREATE"]) {
  mockedAuth.mockResolvedValue({
    expires: new Date(Date.now() + 60_000).toISOString(),
    user: {
      id: "srijan-subject",
      issuer: "https://issuer.example.invalid",
      tenantScope: "acme-corp",
      roles: ["REQUESTER"],
      permissions,
      name: "Test User",
      email: "user@example.invalid",
    },
  } as never)
  mockedGetToken.mockResolvedValue({
    sub: "srijan-subject",
    issuer: "https://issuer.example.invalid",
    tenantScope: "acme-corp",
    roles: ["REQUESTER"],
    permissions,
    accessToken,
    accessTokenExpiresAt: Math.floor(Date.now() / 1000) + 300,
  } as never)
}

function routeRequest(
  path: string,
  method = "GET",
  body?: unknown,
  extraHeaders: Record<string, string> = {},
): Request {
  const headers = new Headers({
    Origin: "http://localhost:3000",
    "Sec-Fetch-Site": "same-origin",
    ...extraHeaders,
  })
  if (body !== undefined) headers.set("Content-Type", "application/json")
  return new Request(`http://localhost:3000/api/change-pilot/${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

const context = (segments: string[]) => ({ params: Promise.resolve({ segments }) }) as never

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal("fetch", vi.fn())
  setValidEnvironment()
  setValidSession()
})

describe("OIDC configuration and claims", () => {
  it("fails closed when OIDC or session configuration is missing or invalid", () => {
    expect(() => loadAuthEnvironment({})).toThrow(/AUTH_SECRET/)
    expect(() => loadAuthEnvironment({
      AUTH_SECRET: "S".repeat(48),
      AUTH_URL: "https://frontend.example.invalid",
      OIDC_ISSUER_URL: "http://idp.example.invalid",
      OIDC_CLIENT_ID: "client",
      OIDC_CLIENT_SECRET: "secret",
      CHANGEPILOT_API_BASE_URL: "https://api.example.invalid",
      NODE_ENV: "production",
    })).toThrow(/OIDC_ISSUER_URL/)
  })

  it("validates issuer, audience, and tenant and maps only trusted claims", () => {
    const config = loadAuthEnvironment(process.env)
    const identity = validateOidcIdentity({
      iss: config.oidcIssuer,
      sub: "subject-1",
      aud: config.oidcClientId,
      tenant_id: "acme-corp",
      roles: ["REQUESTER"],
      permissions: ["CROSS_TENANT_READ"],
    }, config)
    expect(identity.tenantScope).toBe("acme-corp")
    expect(identity.permissions).toContain("CROSS_TENANT_READ")
    expect(() => validateOidcIdentity({ ...identity, iss: "https://attacker.invalid" }, config)).toThrow()
    expect(() => validateOidcIdentity({ sub: "subject-2", iss: config.oidcIssuer, aud: config.oidcClientId }, config)).toThrow(/tenant/)
  })

  it("reads optional OIDC_AUDIENCE when configured and omits it when blank", () => {
    expect(loadAuthEnvironment(process.env).oidcAudience).toBeUndefined()
    const withAudience = loadAuthEnvironment({
      ...process.env,
      OIDC_AUDIENCE: "https://changepilot-api",
    })
    expect(withAudience.oidcAudience).toBe("https://changepilot-api")
  })
})

describe("same-origin BFF security and allowlist", () => {
  it("rejects an unauthenticated request before the backend call", async () => {
    mockedAuth.mockResolvedValue(null as never)
    const response = await GET(routeRequest("requests"), context(["requests"]))
    expect(response.status).toBe(401)
    expect(vi.mocked(fetch)).not.toHaveBeenCalled()
  })

  it("rejects an expired access token before contacting the backend", async () => {
    mockedGetToken.mockResolvedValue({
      sub: "srijan-subject",
      issuer: "https://issuer.example.invalid",
      tenantScope: "acme-corp",
      roles: ["REQUESTER"],
      permissions: ["TENANT_READ", "TENANT_REQUEST_CREATE"],
      accessToken,
      accessTokenExpiresAt: Math.floor(Date.now() / 1000) - 1,
    } as never)
    const response = await GET(routeRequest("requests"), context(["requests"]))
    expect(response.status).toBe(401)
    expect(await response.json()).toMatchObject({ error: { code: "UNAUTHENTICATED" } })
    expect(vi.mocked(fetch)).not.toHaveBeenCalled()
  })

  it("calls an allowed operation with the server-held bearer token and ignores browser Authorization", async () => {
    vi.mocked(fetch).mockResolvedValue(Response.json([{ tenant_id: "acme-corp" }]))
    const response = await GET(
      routeRequest("requests", "GET", undefined, { Authorization: "Bearer browser-forged-token" }),
      context(["requests"]),
    )
    expect(response.status).toBe(200)
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1)
    const [, init] = vi.mocked(fetch).mock.calls[0]
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${accessToken}`)
    expect(String(init?.headers)).not.toContain("browser-forged-token")
    expect(await response.text()).not.toContain(accessToken)
  })

  it("rejects arbitrary routes, traversal, and unsupported methods", async () => {
    const unknown = await GET(routeRequest("https:/attacker.invalid"), context(["https:", "attacker.invalid"]))
    expect(unknown.status).toBe(404)
    expect(isSafeResourceId("..\\secrets")).toBe(false)
    expect(isSafeResourceId("abc/def")).toBe(false)
    const unsupported = await PUT(routeRequest("requests", "PUT"), context(["requests"]))
    expect(unsupported.status).toBe(405)
    const unsupportedDelete = await DELETE(routeRequest("requests", "DELETE"), context(["requests"]))
    expect(unsupportedDelete.status).toBe(405)
    expect(vi.mocked(fetch)).not.toHaveBeenCalled()
  })

  it("enforces same-origin protections for mutation routes", async () => {
    const crossOrigin = new Request("http://localhost:3000/api/change-pilot/requests", {
      method: "POST",
      headers: { Origin: "https://attacker.invalid", "Content-Type": "application/json" },
      body: "{}",
    })
    expect((await POST(crossOrigin, context(["requests"]))).status).toBe(403)
    const missingOrigin = new Request("http://localhost:3000/api/change-pilot/requests", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })
    expect((await POST(missingOrigin, context(["requests"]))).status).toBe(403)
    expect(vi.mocked(fetch)).not.toHaveBeenCalled()
  })

  it("overwrites tenant scope from the validated session and rejects a mismatched client tenant", async () => {
    const body = {
      feature_name: "feature-x",
      desired_enabled: true,
      requested_duration_seconds: 3600,
      reason: "Scoped rollout test",
    }
    vi.mocked(fetch).mockResolvedValue(Response.json({ request_id: "request-id" }, { status: 201 }))
    const allowed = await POST(routeRequest("requests", "POST", body), context(["requests"]))
    expect(allowed.status).toBe(201)
    const [, init] = vi.mocked(fetch).mock.calls[0]
    expect(JSON.parse(String(init?.body)).tenant_id).toBe("acme-corp")
    const denied = await POST(
      routeRequest("requests", "POST", { ...body, tenant_id: "northstar-ai" }),
      context(["requests"]),
    )
    expect(denied.status).toBe(403)
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1)
  })

  it("only permits an explicit cross-tenant permission to choose a different list scope", () => {
    const identity: Parameters<typeof resolveBackendOperation>[3] = {
      accessToken,
      tenantScope: "acme-corp",
      roles: ["REQUESTER"],
      permissions: ["TENANT_READ"],
    }
    const url = new URL("http://localhost/api/change-pilot/requests?tenant_id=northstar-ai")
    const denied = resolveBackendOperation("GET", ["requests"], url, identity)
    expect(denied).toBeInstanceOf(Response)
    if (denied instanceof Response) expect(denied.status).toBe(403)
    const allowed = resolveBackendOperation("GET", ["requests"], url, {
      ...identity,
      permissions: ["TENANT_READ", "CROSS_TENANT_READ"],
    })
    expect(allowed).not.toBeInstanceOf(Response)
    if (!(allowed instanceof Response)) expect(allowed.query?.get("tenant_id")).toBe("northstar-ai")
    const tooManyRequests = resolveBackendOperation(
      "GET",
      ["requests"],
      new URL("http://localhost/api/change-pilot/requests?limit=501"),
      identity,
    )
    expect(tooManyRequests).toBeInstanceOf(Response)
    if (tooManyRequests instanceof Response) expect(tooManyRequests.status).toBe(400)
  })

  it.each([
    [401, 401, "UPSTREAM_UNAUTHORIZED"],
    [403, 403, "UPSTREAM_FORBIDDEN"],
    [409, 409, "STATE_CONFLICT"],
    [422, 422, "VALIDATION_ERROR"],
    [503, 502, "BACKEND_UNAVAILABLE"],
  ])("maps backend %i to a safe frontend error", async (upstreamStatus, expectedStatus, expectedCode) => {
    vi.mocked(fetch).mockResolvedValue(new Response(JSON.stringify({
      error: { code: "INTERNAL", message: `leaked ${accessToken} and provider-secret` },
    }), { status: upstreamStatus, headers: { "Content-Type": "application/json" } }))
    const response = await GET(routeRequest("requests"), context(["requests"]))
    const text = await response.text()
    expect(response.status).toBe(expectedStatus)
    expect(text).toContain(expectedCode)
    expect(text).not.toContain(accessToken)
    expect(text).not.toContain("provider-secret")
  })

  it("maps upstream timeout and malformed JSON to safe failures", async () => {
    const timeout = new Error("timed out with provider-secret")
    timeout.name = "TimeoutError"
    vi.mocked(fetch).mockRejectedValueOnce(timeout)
    const timeoutResponse = await GET(routeRequest("requests"), context(["requests"]))
    const timeoutText = await timeoutResponse.text()
    expect(timeoutResponse.status).toBe(504)
    expect(timeoutText).toContain("BACKEND_TIMEOUT")
    expect(timeoutText).not.toContain("provider-secret")

    vi.mocked(fetch).mockResolvedValueOnce(new Response("not-json", {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }))
    const malformedResponse = await GET(routeRequest("requests"), context(["requests"]))
    const malformedText = await malformedResponse.text()
    expect(malformedResponse.status).toBe(502)
    expect(malformedText).toContain("INVALID_BACKEND_RESPONSE")
  })

  it("removes token fields and token values from successful backend JSON", async () => {
    vi.mocked(fetch).mockResolvedValue(Response.json({
      item: "returned",
      access_token: accessToken,
      message: `provider response mentioned ${accessToken}`,
    }))
    const response = await GET(routeRequest("requests"), context(["requests"]))
    const text = await response.text()
    expect(text).not.toContain("access_token")
    expect(text).not.toContain(accessToken)
  })

  it("does not log tokens or expose worker operations", async () => {
    const logSpy = vi.spyOn(console, "error").mockImplementation(() => undefined)
    const status = await GET(routeRequest("worker/status"), context(["worker", "status"]))
    const run = await POST(routeRequest("worker/run-once", "POST", {}), context(["worker", "run-once"]))
    expect(status.status).toBe(404)
    expect(run.status).toBe(404)
    expect(logSpy).not.toHaveBeenCalled()
    expect(vi.mocked(fetch)).not.toHaveBeenCalled()
  })
})

const rollout = (status: string): RolloutResponse => ({
  rollout_id: "a1234567-1234-1234-1234-123456789012",
  request_id: "b1234567-1234-1234-1234-123456789012",
  project_id: 1,
  environment_id: 2,
  feature_id: 3,
  tenant_id: "acme-corp",
  status,
  previous_version_uuid: "previous",
  applied_version_uuid: null,
  rollback_version_uuid: null,
  operation_phase: null,
  rollback_attempts: 0,
  requested_expiry_at: "2027-01-01T00:00:00+00:00",
  applied_at: null,
  last_error: null,
  last_reconciled_at: null,
  created_at: "2026-01-01T00:00:00+00:00",
  updated_at: null,
  segment_ownership: {},
})

const verification = (overrides: Partial<RolloutVerificationResponse> = {}): RolloutVerificationResponse => ({
  rollout_id: "a1234567-1234-1234-1234-123456789012",
  status: "ACTIVE",
  verified: true,
  management_verified: true,
  target_evaluation: {
    role: "target",
    tenant_id: "acme-corp",
    expected_enabled: true,
    actual_enabled: true,
    matches_expected: true,
  },
  control_evaluation: {
    role: "control",
    tenant_id: "northstar-ai",
    expected_enabled: false,
    actual_enabled: false,
    matches_expected: true,
  },
  details: {},
  ...overrides,
})

describe("backend state and evidence mapping", () => {
  it.each([
    ["APPLY_UNCERTAIN", "Uncertain"],
    ["ROLLBACK_PENDING", "Rollback pending"],
    ["ROLLBACK_FAILED", "Rollback failed"],
    ["ROLLBACK_UNCERTAIN", "Rollback uncertain"],
    ["ROLLED_BACK", "Restored"],
  ])("maps %s to its explicit persisted display state", (status, expected) => {
    expect(mapRollout(rollout(status)).displayState).toBe(expected)
  })

  it("does not synthesize verification from an ACTIVE rollout or HTTP response", () => {
    const mapped = mapRollout(rollout("ACTIVE"))
    expect(mapped.displayState).toBe("Applied")
    expect(mapped.displayState).not.toBe("Verified")
    expect(mapped.verification).toBeNull()
    expect(isVerified(undefined)).toBe(false)
  })

  it("requires management, target, and control evidence to mark verification verified", () => {
    const good = verification()
    expect(isVerified(good)).toBe(true)
    expect(isVerified(verification({ management_verified: false }))).toBe(false)
    expect(isVerified(verification({
      target_evaluation: { ...good.target_evaluation, matches_expected: false },
    }))).toBe(false)
    const execution: RolloutExecutionResponse = { rollout: rollout("ACTIVE"), verification: good }
    const mapped = mapRolloutExecution(execution)
    expect(mapped.verification?.target.tenant_id).toBe("acme-corp")
    expect(mapped.verification?.control.tenant_id).toBe("northstar-ai")
  })

  it("preserves persisted expiry and audit attribution and timestamp", () => {
    expect(mapRollout(rollout("ACTIVE")).expiryAt).toBe("2027-01-01T00:00:00+00:00")
    const event: AuditEventResponse = {
      event_id: "event-id",
      event_type: "ROLLOUT_VERIFIED",
      request_id: "request-id",
      rollout_id: "rollout-id",
      tenant_id: "acme-corp",
      feature_id: 3,
      actor_id: "alice",
      actor_type: "human",
      actor_key: "https://issuer.example.invalid|alice",
      actor_subject: "alice",
      actor_issuer: "https://issuer.example.invalid",
      actor_roles: ["OPERATOR"],
      identity_verified: true,
      authentication_method: "oidc_jwt",
      trigger_source: "manual_api",
      outcome: "SUCCESS",
      details: { verified: true },
      created_at: "2026-11-29T10:00:00+00:00",
    }
    expect(mapAuditEvent(event)).toEqual(event)
  })
})
