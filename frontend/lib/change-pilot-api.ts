import "server-only"

import { auth } from "@/auth"
import { loadAuthEnvironment } from "@/lib/auth-config"
import type { ChangePilotPermission } from "@/lib/auth-config"
import type { Session } from "next-auth"
import { getToken } from "next-auth/jwt"
import { z } from "zod"

export interface ApiIdentity {
  accessToken: string
  tenantScope: string
  roles: string[]
  permissions: ChangePilotPermission[]
}

export interface BackendOperation {
  method: "GET" | "POST"
  path: string
  query?: URLSearchParams
  body?: Record<string, unknown>
}

const tenantIdSchema = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/)
const changeRequestSchema = z
  .object({
    tenant_id: tenantIdSchema.optional(),
    feature_id: z.number().int().positive().optional(),
    feature_name: z.string().trim().min(1).max(150).optional(),
    feature: z.union([z.number().int().positive(), z.string().trim().min(1)]).optional(),
    desired_enabled: z.boolean(),
    requested_expiry_at: z.string().datetime({ offset: true }).optional(),
    requested_duration_seconds: z.number().int().min(1).max(7_776_000).optional(),
    reason: z.string().trim().min(3).max(1000),
    idempotency_key: z.string().trim().min(1).max(128).optional(),
  })
  .strict()
  .superRefine((data, context) => {
    const featureFields = [data.feature_id, data.feature_name, data.feature].filter(
      (value) => value !== undefined,
    )
    if (featureFields.length !== 1) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Provide exactly one feature identifier." })
    }
    if ((data.requested_expiry_at === undefined) === (data.requested_duration_seconds === undefined)) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Provide exactly one expiry value." })
    }
  })

const reasonSchema = z.object({ reason: z.string().trim().min(3).max(1000) }).strict()
const previewSchema = z.object({}).strict()
const applySchema = z.object({ description: z.string().trim().min(3).max(500).optional() }).strict()
const verifySchema = z.object({ reconcile: z.boolean().optional() }).strict()
const rollbackSchema = z.object({ reason: z.string().trim().min(3).max(1000), confirm_rollback: z.literal(true) }).strict()

function failure(status: number, code: string, message: string, headers?: HeadersInit): Response {
  return Response.json({ error: { code, message } }, { status, headers })
}

export function isSafeResourceId(value: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value) && value !== "." && value !== ".."
}

function sameValues(left: unknown, right: unknown): boolean {
  if (!Array.isArray(left) || !Array.isArray(right)) return false
  return [...left].sort().join("\u0000") === [...right].sort().join("\u0000")
}

export async function getApiIdentity(request: Request): Promise<ApiIdentity | Response> {
  let config
  try {
    config = loadAuthEnvironment()
  } catch {
    return failure(503, "AUTH_CONFIGURATION_ERROR", "Authentication is not configured.")
  }

  let session: Session | null
  let token
  try {
    // In an App Router route handler Auth.js reads the current request cookies
    // from Next's request context. Passing a Request is only supported by its
    // middleware wrapper, not by the zero-argument server helper.
    session = await auth()
    token = await getToken({
      req: request as import("next/server").NextRequest,
      secret: config.authSecret,
      secureCookie: config.secureCookies,
      cookieName: `${config.secureCookies ? "__Secure-" : ""}authjs.session-token`,
    })
  } catch {
    return failure(401, "UNAUTHENTICATED", "Sign in is required.", { "WWW-Authenticate": "Bearer" })
  }

  const user = session?.user
  const accessToken = typeof token?.accessToken === "string" ? token.accessToken : ""
  const tokenExpiresAt = typeof token?.accessTokenExpiresAt === "number" ? token.accessTokenExpiresAt : 0
  if (
    !session ||
    !user ||
    !token ||
    session.error === "AccessTokenExpired" ||
    !accessToken ||
    tokenExpiresAt * 1000 <= Date.now()
  ) {
    return failure(401, "UNAUTHENTICATED", "Sign in is required.", { "WWW-Authenticate": "Bearer" })
  }
  if (
    typeof user.tenantScope !== "string" ||
    !tenantIdSchema.safeParse(user.tenantScope).success ||
    token.tenantScope !== user.tenantScope ||
    !sameValues(token.roles, user.roles) ||
    !sameValues(token.permissions, user.permissions)
  ) {
    return failure(401, "UNAUTHENTICATED", "The authenticated session is invalid.")
  }
  return {
    accessToken,
    tenantScope: user.tenantScope,
    roles: user.roles,
    permissions: user.permissions,
  }
}

function parseQuery(
  rawQuery: URLSearchParams,
  allowed: readonly string[],
  identity: ApiIdentity,
  maxLimit = 1000,
): URLSearchParams | Response {
  for (const key of rawQuery.keys()) {
    if (!allowed.includes(key)) return failure(400, "INVALID_QUERY", "Unsupported query parameter.")
    if (rawQuery.getAll(key).length !== 1) return failure(400, "INVALID_QUERY", "Duplicate query parameters are not supported.")
  }
  const result = new URLSearchParams()
  const requestedTenant = rawQuery.get("tenant_id")
  if (requestedTenant && requestedTenant !== identity.tenantScope && !identity.permissions.includes("CROSS_TENANT_READ")) {
    return failure(403, "AUTHORIZATION_FORBIDDEN", "Access denied for the requested tenant.")
  }
  const scopedTenant = requestedTenant ?? identity.tenantScope
  if (scopedTenant) result.set("tenant_id", scopedTenant)
  for (const key of allowed) {
    if (key === "tenant_id") continue
    const value = rawQuery.get(key)
    if (value !== null) result.set(key, value)
  }
  const limit = result.get("limit")
  if (limit !== null && (!/^\d+$/.test(limit) || Number(limit) < 1 || Number(limit) > maxLimit)) {
    return failure(400, "INVALID_QUERY", `The limit must be between 1 and ${maxLimit}.`)
  }
  return result
}

function parseBody(schema: z.ZodType<Record<string, unknown>>, rawBody: unknown): Record<string, unknown> | Response {
  const parsed = schema.safeParse(rawBody)
  if (!parsed.success) return failure(422, "VALIDATION_ERROR", "Request payload is invalid.")
  return parsed.data
}

export function resolveBackendOperation(
  method: string,
  segments: string[],
  url: URL,
  identity: ApiIdentity,
  rawBody?: unknown,
): BackendOperation | Response {
  const verb = method.toUpperCase()
  const isGet = verb === "GET"
  const isPost = verb === "POST"
  if (!isGet && !isPost) return failure(405, "METHOD_NOT_ALLOWED", "HTTP method is not supported.", { Allow: "GET, POST" })

  const [resource, resourceId, action] = segments
  const listQuery = (keys: readonly string[], maxLimit?: number) => parseQuery(url.searchParams, keys, identity, maxLimit)
  const idPath = resourceId && isSafeResourceId(resourceId) ? encodeURIComponent(resourceId) : ""

  if (resource === "requests" && segments.length === 1) {
    if (isGet) {
      const query = listQuery(["status", "tenant_id", "limit"], 500)
      return query instanceof Response ? query : { method: "GET", path: "/api/v1/requests", query }
    }
    const body = parseBody(changeRequestSchema as z.ZodType<Record<string, unknown>>, rawBody)
    if (body instanceof Response) return body
    const clientTenant = body.tenant_id
    if (clientTenant !== undefined && clientTenant !== identity.tenantScope) {
      return failure(403, "AUTHORIZATION_FORBIDDEN", "A request must use the authenticated tenant.")
    }
    return {
      method: "POST",
      path: "/api/v1/requests",
      body: { ...body, tenant_id: identity.tenantScope },
    }
  }

  if (resource === "requests" && idPath && segments.length === 2 && isGet) {
    return { method: "GET", path: `/api/v1/requests/${idPath}` }
  }
  if (resource === "requests" && idPath && segments.length === 3 && isPost) {
    if (action === "preview") {
      const body = parseBody(previewSchema as z.ZodType<Record<string, unknown>>, rawBody ?? {})
      return body instanceof Response ? body : { method: "POST", path: `/api/v1/requests/${idPath}/preview`, body }
    }
    if (action === "approve" || action === "reject") {
      const body = parseBody(reasonSchema as z.ZodType<Record<string, unknown>>, rawBody)
      return body instanceof Response ? body : { method: "POST", path: `/api/v1/requests/${idPath}/${action}`, body }
    }
    if (action === "apply") {
      const body = parseBody(applySchema as z.ZodType<Record<string, unknown>>, rawBody ?? {})
      return body instanceof Response ? body : { method: "POST", path: `/api/v1/requests/${idPath}/apply`, body }
    }
  }

  if (resource === "rollouts" && segments.length === 1 && isGet) {
    const query = listQuery(["tenant_id", "status"])
    return query instanceof Response ? query : { method: "GET", path: "/api/v1/rollouts", query }
  }
  if (resource === "rollouts" && idPath && segments.length === 2 && isGet) {
    return { method: "GET", path: `/api/v1/rollouts/${idPath}` }
  }
  if (resource === "rollouts" && idPath && segments.length === 3 && isPost) {
    if (action === "verify") {
      const body = parseBody(verifySchema as z.ZodType<Record<string, unknown>>, rawBody ?? {})
      return body instanceof Response ? body : { method: "POST", path: `/api/v1/rollouts/${idPath}/verify`, body }
    }
    if (action === "rollback") {
      const body = parseBody(rollbackSchema as z.ZodType<Record<string, unknown>>, rawBody)
      return body instanceof Response ? body : { method: "POST", path: `/api/v1/rollouts/${idPath}/rollback`, body }
    }
  }
  if (resource === "audit" && segments.length === 1 && isGet) {
    const query = listQuery(["request_id", "rollout_id", "event_type", "tenant_id", "limit"])
    return query instanceof Response ? query : { method: "GET", path: "/api/v1/audit", query }
  }
  if (resource === "audit" && idPath && segments.length === 2 && isGet) {
    return { method: "GET", path: `/api/v1/audit/${idPath}` }
  }
  return failure(404, "NOT_FOUND", "The requested ChangePilot operation was not found.")
}

function safeBackendError(status: number): { status: number; code: string; message: string } {
  if (status === 401) return { status: 401, code: "UPSTREAM_UNAUTHORIZED", message: "ChangePilot authentication was rejected." }
  if (status === 403) return { status: 403, code: "UPSTREAM_FORBIDDEN", message: "You are not authorized for this ChangePilot action." }
  if (status === 404) return { status: 404, code: "NOT_FOUND", message: "The requested ChangePilot record was not found." }
  if (status === 409) return { status: 409, code: "STATE_CONFLICT", message: "The requested change conflicts with the current state." }
  if (status === 422) return { status: 422, code: "VALIDATION_ERROR", message: "The ChangePilot request is invalid." }
  if (status === 429) return { status: 429, code: "RATE_LIMITED", message: "ChangePilot is temporarily rate limiting requests." }
  if (status >= 500) return { status: 502, code: "BACKEND_UNAVAILABLE", message: "ChangePilot is temporarily unavailable." }
  return { status: 502, code: "BACKEND_ERROR", message: "The ChangePilot API request failed." }
}

function sanitizeJson(value: unknown, secrets: string[]): unknown {
  if (Array.isArray(value)) return value.map((item) => sanitizeJson(item, secrets))
  if (value && typeof value === "object") {
    const safe: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value)) {
      if (/access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization|api[_-]?key/i.test(key)) continue
      safe[key] = sanitizeJson(item, secrets)
    }
    return safe
  }
  if (typeof value === "string") {
    return secrets.reduce((text, secret) => (secret ? text.split(secret).join("[redacted]") : text), value)
  }
  return value
}

export async function sendBackendOperation(
  identity: ApiIdentity,
  operation: BackendOperation,
): Promise<Response> {
  const config = loadAuthEnvironment()
  const backendUrl = new URL(operation.path, config.changePilotApiBaseUrl)
  if (operation.query) backendUrl.search = operation.query.toString()
  const headers = new Headers({
    Accept: "application/json",
    Authorization: `Bearer ${identity.accessToken}`,
  })
  let body: string | undefined
  if (operation.body !== undefined) {
    headers.set("Content-Type", "application/json")
    body = JSON.stringify(operation.body)
  }

  let response: Response
  try {
    response = await fetch(backendUrl, {
      method: operation.method,
      headers,
      body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    })
  } catch (error) {
    const timedOut = error instanceof Error && error.name === "TimeoutError"
    return failure(timedOut ? 504 : 502, timedOut ? "BACKEND_TIMEOUT" : "BACKEND_UNAVAILABLE", "ChangePilot is temporarily unavailable.")
  }
  if (response.status >= 300 && response.status < 400) {
    return failure(502, "BACKEND_REDIRECT_REJECTED", "The ChangePilot API returned an unsupported redirect.")
  }
  if (!response.ok) {
    const mapped = safeBackendError(response.status)
    return failure(mapped.status, mapped.code, mapped.message)
  }
  if (response.status === 204) return new Response(null, { status: 204 })
  try {
    const payload: unknown = await response.json()
    return Response.json(sanitizeJson(payload, [identity.accessToken]), { status: response.status })
  } catch {
    return failure(502, "INVALID_BACKEND_RESPONSE", "The ChangePilot API returned an invalid response.")
  }
}
