import type { ChangePilotPermission } from "@/lib/auth-config"
import type { ChangeRequestResponse, RolloutResponse } from "@/lib/change-pilot-types"

export interface DashboardIdentity {
  id: string
  tenantScope: string
  roles: string[]
  permissions: ChangePilotPermission[]
  name?: string | null
  email?: string | null
}

export function hasPermission(identity: DashboardIdentity, permission: ChangePilotPermission): boolean {
  return identity.permissions.includes(permission)
}

export function hasRoleAndPermission(
  identity: DashboardIdentity,
  role: string,
  permission: ChangePilotPermission,
): boolean {
  return identity.roles.includes(role) && hasPermission(identity, permission)
}

export async function runExclusiveAction<T>(
  lock: { current: boolean },
  action: () => Promise<T>,
): Promise<{ started: boolean; value?: T }> {
  if (lock.current) return { started: false }
  lock.current = true
  try {
    return { started: true, value: await action() }
  } finally {
    lock.current = false
  }
}

export function isPendingApproval(request: ChangeRequestResponse): boolean {
  return request.status === "PENDING_APPROVAL"
}

export function featureNameForRollout(
  rollout: RolloutResponse,
  requests: ChangeRequestResponse[],
): string {
  const matchingRequest = requests.find((request) =>
    request.feature_id === rollout.feature_id &&
    request.tenant_id === rollout.tenant_id &&
    (request.rollout_id === rollout.rollout_id || request.request_id === rollout.request_id),
  )
  return matchingRequest?.feature_name ?? `Feature #${rollout.feature_id}`
}

export function actionForAuditEvent(eventType: string): string {
  return eventType
    .toLowerCase()
    .split("_")
    .filter(Boolean)
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join(" ")
}
