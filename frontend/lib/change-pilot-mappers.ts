import type {
  AuditEventResponse,
  RolloutExecutionResponse,
  RolloutResponse,
  RolloutVerificationResponse,
  TenantEvaluationCheck,
} from "@/lib/change-pilot-types"

export type PersistedRolloutDisplayState =
  | "Applied"
  | "Applying"
  | "Rollback pending"
  | "Rollback failed"
  | "Rollback uncertain"
  | "Uncertain"
  | "Failed"
  | "Restored"
  | "Unknown"

export interface MappedVerification {
  verified: boolean
  managementVerified: boolean
  target: TenantEvaluationCheck
  control: TenantEvaluationCheck
  status: string
}

export interface MappedRollout {
  rolloutId: string
  requestId: string | null
  tenantId: string
  featureId: number
  persistedStatus: string
  displayState: PersistedRolloutDisplayState
  expiryAt: string | null
  appliedAt: string | null
  operationPhase: string | null
  lastError: string | null
  lastReconciledAt: string | null
  verification: MappedVerification | null
}

const persistedStateMap: Record<string, PersistedRolloutDisplayState> = {
  ACTIVE: "Applied",
  APPLYING: "Applying",
  APPLY_UNCERTAIN: "Uncertain",
  ROLLBACK_PENDING: "Rollback pending",
  ROLLBACK_FAILED: "Rollback failed",
  ROLLBACK_UNCERTAIN: "Rollback uncertain",
  ROLLING_BACK: "Rollback pending",
  ROLLED_BACK: "Restored",
  FAILED: "Failed",
}

function mapVerification(response: RolloutVerificationResponse): MappedVerification {
  const checksMatch = response.target_evaluation.matches_expected && response.control_evaluation.matches_expected
  return {
    verified: response.verified === true && response.management_verified === true && checksMatch,
    managementVerified: response.management_verified === true,
    target: response.target_evaluation,
    control: response.control_evaluation,
    status: response.status,
  }
}

export function mapRollout(
  rollout: RolloutResponse,
  verification?: RolloutVerificationResponse | null,
): MappedRollout {
  return {
    rolloutId: rollout.rollout_id,
    requestId: rollout.request_id ?? null,
    tenantId: rollout.tenant_id,
    featureId: rollout.feature_id,
    persistedStatus: rollout.status,
    displayState: persistedStateMap[rollout.status] ?? "Unknown",
    expiryAt: rollout.requested_expiry_at ?? null,
    appliedAt: rollout.applied_at ?? null,
    operationPhase: rollout.operation_phase ?? null,
    lastError: rollout.last_error ?? null,
    lastReconciledAt: rollout.last_reconciled_at ?? null,
    verification: verification ? mapVerification(verification) : null,
  }
}

export function mapRolloutExecution(execution: RolloutExecutionResponse): MappedRollout {
  return mapRollout(execution.rollout, execution.verification)
}

export function isVerified(verification: RolloutVerificationResponse | null | undefined): boolean {
  return Boolean(
    verification?.verified === true &&
      verification.management_verified === true &&
      verification.target_evaluation.matches_expected === true &&
      verification.control_evaluation.matches_expected === true,
  )
}

export function mapAuditEvent(event: AuditEventResponse): AuditEventResponse {
  // Keep server actor attribution, tenant, outcome, details, and timestamp unchanged.
  return { ...event, actor_roles: [...event.actor_roles], details: { ...event.details } }
}

export function mapAuditEvents(events: AuditEventResponse[]): AuditEventResponse[] {
  return events.map(mapAuditEvent)
}
