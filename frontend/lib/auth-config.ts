import "server-only"

export const CHANGE_PILOT_ROLES = ["REQUESTER", "APPROVER", "OPERATOR", "ADMIN"] as const
export type ChangePilotRole = (typeof CHANGE_PILOT_ROLES)[number]

export const CHANGE_PILOT_PERMISSIONS = [
  "TENANT_READ",
  "TENANT_REQUEST_CREATE",
  "TENANT_APPROVE",
  "TENANT_OPERATE",
  "CROSS_TENANT_READ",
  "SYSTEM_WORKER_RUN",
  "SYSTEM_WORKER_STATUS",
] as const
export type ChangePilotPermission = (typeof CHANGE_PILOT_PERMISSIONS)[number]

export interface AuthEnvironment {
  authSecret: string
  authUrl: URL
  secureCookies: boolean
  sessionMaxAgeSeconds: number
  oidcIssuer: string
  oidcClientId: string
  oidcClientSecret: string
  oidcAudience?: string
  changePilotApiBaseUrl: URL
  tenantClaim: string
  rolesClaim: string
  groupsClaim: string
  permissionsClaim: string
  roleMapping: Record<string, ChangePilotRole>
  permissionMapping: Record<string, ChangePilotPermission>
}

type Environment = Record<string, string | undefined>

function required(env: Environment, name: string): string {
  const value = env[name]?.trim()
  if (!value) throw new Error(`Missing required server configuration: ${name}`)
  return value
}

function parseUrl(
  raw: string,
  name: string,
  options: { allowLoopbackHttp: boolean; env: Environment; originOnly?: boolean },
): URL {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new Error(`${name} must be an absolute URL.`)
  }
  const loopback = ["localhost", "127.0.0.1", "::1"].includes(url.hostname)
  const allowedHttp = options.allowLoopbackHttp && options.env.NODE_ENV !== "production" && loopback
  if (
    !["https:", ...(allowedHttp ? ["http:"] : [])].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (options.originOnly && url.pathname !== "/")
  ) {
    throw new Error(`${name} must be a safe ${allowedHttp ? "HTTPS or loopback HTTP" : "HTTPS"} URL.`)
  }
  return url
}

function parseClaimPath(raw: string | undefined, fallback: string, name: string): string {
  const path = raw?.trim() || fallback
  if (!/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/.test(path)) {
    throw new Error(`${name} must be a dotted claim path.`)
  }
  return path
}

function parseMapping<T extends string>(
  raw: string | undefined,
  name: string,
  allowedValues: readonly T[],
): Record<string, T> {
  if (!raw?.trim()) return {}
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    throw new Error(`${name} must be a JSON object.`)
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${name} must be a JSON object.`)
  }
  const result: Record<string, T> = {}
  for (const [key, target] of Object.entries(value)) {
    if (!key.trim() || typeof target !== "string" || !allowedValues.includes(target as T)) {
      throw new Error(`${name} contains an invalid mapping.`)
    }
    result[key.trim()] = target as T
  }
  return result
}

export function loadAuthEnvironment(env: Environment = process.env): AuthEnvironment {
  const authSecret = required(env, "AUTH_SECRET")
  if (authSecret.length < 32 || /placeholder|replace[-_ ]?me|changeme/i.test(authSecret)) {
    throw new Error("AUTH_SECRET must be a non-placeholder secret of at least 32 characters.")
  }

  const authUrl = parseUrl(required(env, "AUTH_URL"), "AUTH_URL", {
    allowLoopbackHttp: true,
    env,
    originOnly: true,
  })
  const oidcIssuer = required(env, "OIDC_ISSUER_URL")
  parseUrl(oidcIssuer, "OIDC_ISSUER_URL", {
    allowLoopbackHttp: false,
    env,
    originOnly: false,
  })
  const oidcClientId = required(env, "OIDC_CLIENT_ID")
  const oidcClientSecret = required(env, "OIDC_CLIENT_SECRET")
  if (/placeholder|replace[-_ ]?me|changeme/i.test(oidcClientId + oidcClientSecret)) {
    throw new Error("OIDC client configuration must not contain placeholder credentials.")
  }
  const oidcAudience = env.OIDC_AUDIENCE?.trim() || undefined

  const changePilotApiBaseUrl = parseUrl(
    required(env, "CHANGEPILOT_API_BASE_URL"),
    "CHANGEPILOT_API_BASE_URL",
    { allowLoopbackHttp: true, env, originOnly: true },
  )
  const sessionMaxAgeSeconds = Number(env.AUTH_SESSION_MAX_AGE_SECONDS ?? "28800")
  if (!Number.isInteger(sessionMaxAgeSeconds) || sessionMaxAgeSeconds < 300 || sessionMaxAgeSeconds > 86400) {
    throw new Error("AUTH_SESSION_MAX_AGE_SECONDS must be an integer from 300 through 86400.")
  }

  return {
    authSecret,
    authUrl,
    secureCookies: authUrl.protocol === "https:",
    sessionMaxAgeSeconds,
    oidcIssuer,
    oidcClientId,
    oidcClientSecret,
    oidcAudience,
    changePilotApiBaseUrl,
    tenantClaim: parseClaimPath(env.CHANGEPILOT_OIDC_TENANT_CLAIM, "tenant_id", "CHANGEPILOT_OIDC_TENANT_CLAIM"),
    rolesClaim: parseClaimPath(env.CHANGEPILOT_OIDC_ROLES_CLAIM, "roles", "CHANGEPILOT_OIDC_ROLES_CLAIM"),
    groupsClaim: parseClaimPath(env.CHANGEPILOT_OIDC_GROUPS_CLAIM, "groups", "CHANGEPILOT_OIDC_GROUPS_CLAIM"),
    permissionsClaim: parseClaimPath(
      env.CHANGEPILOT_OIDC_PERMISSIONS_CLAIM,
      "permissions",
      "CHANGEPILOT_OIDC_PERMISSIONS_CLAIM",
    ),
    roleMapping: parseMapping(env.CHANGEPILOT_OIDC_ROLE_MAPPING, "CHANGEPILOT_OIDC_ROLE_MAPPING", CHANGE_PILOT_ROLES),
    permissionMapping: parseMapping(
      env.CHANGEPILOT_OIDC_PERMISSION_MAPPING,
      "CHANGEPILOT_OIDC_PERMISSION_MAPPING",
      CHANGE_PILOT_PERMISSIONS,
    ),
  }
}
