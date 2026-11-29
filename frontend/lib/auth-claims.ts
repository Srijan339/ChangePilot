import {
  CHANGE_PILOT_PERMISSIONS,
  CHANGE_PILOT_ROLES,
  type AuthEnvironment,
  type ChangePilotPermission,
  type ChangePilotRole,
} from "@/lib/auth-config"

export interface ValidatedIdentity {
  subject: string
  issuer: string
  tenantScope: string
  roles: ChangePilotRole[]
  permissions: ChangePilotPermission[]
  name?: string
  email?: string
}

function claimAtPath(claims: Record<string, unknown>, path: string): unknown {
  return path.split(".").reduce<unknown>((value, part) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return undefined
    return (value as Record<string, unknown>)[part]
  }, claims)
}

function stringValues(value: unknown): string[] {
  const values = typeof value === "string" ? [value] : Array.isArray(value) ? value : []
  return [...new Set(values.filter((item): item is string => typeof item === "string").map((item) => item.trim()).filter(Boolean))]
}

function isOneOf<T extends string>(value: string, choices: readonly T[]): value is T {
  return choices.includes(value as T)
}

export function validateOidcIdentity(
  claims: Record<string, unknown>,
  config: AuthEnvironment,
): ValidatedIdentity {
  const subject = typeof claims.sub === "string" ? claims.sub.trim() : ""
  const issuer = typeof claims.iss === "string" ? claims.iss.trim() : ""
  const audience = typeof claims.aud === "string" ? [claims.aud] : stringValues(claims.aud)
  const tenant = claimAtPath(claims, config.tenantClaim)
  const tenantScope = typeof tenant === "string" ? tenant.trim() : ""
  if (!subject || issuer !== config.oidcIssuer || !audience.includes(config.oidcClientId)) {
    throw new Error("OIDC identity issuer, subject, or audience is invalid.")
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(tenantScope)) {
    throw new Error("OIDC identity is missing a valid tenant claim.")
  }

  const roleValues = [
    ...stringValues(claimAtPath(claims, config.rolesClaim)),
    ...stringValues(claimAtPath(claims, config.groupsClaim)),
  ]
  const roles: ChangePilotRole[] = []
  for (const value of roleValues) {
    const role = Object.keys(config.roleMapping).length > 0
      ? config.roleMapping[value]
      : isOneOf(value, CHANGE_PILOT_ROLES) ? value : undefined
    if (role && !roles.includes(role)) roles.push(role)
  }
  const roleDefaults: Record<ChangePilotRole, ChangePilotPermission[]> = {
    REQUESTER: ["TENANT_READ", "TENANT_REQUEST_CREATE"],
    APPROVER: ["TENANT_READ", "TENANT_APPROVE"],
    OPERATOR: ["TENANT_READ", "TENANT_OPERATE"],
    ADMIN: ["TENANT_READ"],
  }
  const permissions: ChangePilotPermission[] = roles.flatMap((role) => roleDefaults[role])
  const permissionInputs = [
    ...stringValues(claimAtPath(claims, config.permissionsClaim)),
    ...stringValues(claimAtPath(claims, config.rolesClaim)),
    ...stringValues(claimAtPath(claims, config.groupsClaim)),
  ]
  for (const value of permissionInputs) {
    const permission = config.permissionMapping[value] ?? (isOneOf(value, CHANGE_PILOT_PERMISSIONS) ? value : undefined)
    if (permission && !permissions.includes(permission)) permissions.push(permission)
  }

  return {
    subject,
    issuer,
    tenantScope,
    roles,
    permissions,
    name: typeof claims.name === "string" ? claims.name : undefined,
    email: typeof claims.email === "string" ? claims.email : undefined,
  }
}

export function publicSessionIdentity(identity: ValidatedIdentity) {
  return {
    id: identity.subject,
    issuer: identity.issuer,
    tenantScope: identity.tenantScope,
    roles: [...identity.roles],
    permissions: [...identity.permissions],
    name: identity.name,
    email: identity.email,
  }
}
