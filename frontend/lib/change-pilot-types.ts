export interface ApprovalDecisionResponse {
  decision_id: string
  request_id: string
  decision: "APPROVED" | "REJECTED"
  approver_id: string
  actor_type?: string | null
  actor_key?: string | null
  actor_subject?: string | null
  actor_issuer?: string | null
  actor_roles: string[]
  identity_verified: boolean
  authentication_method?: string | null
  reason: string
  decided_at: string
  policy_self_approval_allowed: boolean
}

export interface ChangeRequestResponse {
  request_id: string
  project_id: number
  environment_id: number
  feature_id: number
  feature_name: string
  tenant_id: string
  desired_enabled: boolean
  requested_expiry_at?: string | null
  requested_duration_seconds?: number | null
  applied_at?: string | null
  reason: string
  requester_id: string
  actor_type?: string | null
  actor_key?: string | null
  actor_subject?: string | null
  actor_issuer?: string | null
  actor_roles: string[]
  identity_verified: boolean
  authentication_method?: string | null
  status: string
  rollout_id?: string | null
  idempotency_key?: string | null
  preview_summary?: Record<string, unknown> | null
  previewed_at?: string | null
  created_at: string
  updated_at: string
  approval_decision?: ApprovalDecisionResponse | null
}

export interface ChangeRequestCreate {
  feature_id?: number
  feature_name?: string
  desired_enabled: boolean
  requested_expiry_at?: string
  requested_duration_seconds?: number
  reason: string
  idempotency_key?: string
}

export interface PreviewResponse {
  request_id: string
  tenant_id: string
  feature_id: number
  feature_name: string
  desired_enabled: boolean
  live_version_uuid: string
  use_v2_feature_versioning: boolean
  change_requests_enabled: boolean
  environment_default_enabled: boolean
  target_segment_exists: boolean
  target_segment_id: number | null
  target_segment_name: string
  existing_target_override_enabled: boolean | null
  target_baseline_enabled?: boolean | null
  control_tenant_id?: string | null
  control_baseline_enabled?: boolean | null
  can_apply: boolean
  warnings: string[]
  blocking_reasons: string[]
  previewed_at: string
}

export interface TenantEvaluationCheck {
  role: string
  tenant_id: string
  expected_enabled: boolean
  actual_enabled?: boolean | null
  matches_expected: boolean
  error?: string | null
  retryable?: boolean
  failure_class?: string | null
}

export interface RolloutVerificationResponse {
  rollout_id: string
  status: string
  verified: boolean
  management_verified: boolean
  live_version_uuid?: string | null
  target_evaluation: TenantEvaluationCheck
  control_evaluation: TenantEvaluationCheck
  details: Record<string, unknown>
}

export interface RolloutResponse {
  rollout_id: string
  request_id?: string | null
  project_id: number
  environment_id: number
  feature_id: number
  tenant_id: string
  control_tenant_id?: string | null
  status: string
  previous_version_uuid: string
  applied_version_uuid?: string | null
  rollback_version_uuid?: string | null
  target_segment_id?: number | null
  operation_phase?: string | null
  rollback_attempts: number
  requested_expiry_at?: string | null
  applied_at?: string | null
  last_error?: string | null
  last_reconciled_at?: string | null
  created_at: string
  updated_at?: string | null
  segment_ownership: Record<string, unknown>
}

export interface RolloutExecutionResponse {
  rollout: RolloutResponse
  verification: RolloutVerificationResponse
}

export interface AuditEventResponse {
  event_id: string
  event_type: string
  request_id?: string | null
  rollout_id?: string | null
  tenant_id?: string | null
  feature_id?: number | null
  actor_id?: string | null
  actor_type?: string | null
  actor_key?: string | null
  actor_subject?: string | null
  actor_issuer?: string | null
  actor_roles: string[]
  identity_verified: boolean
  authentication_method?: string | null
  trigger_source?: string | null
  outcome: string
  details: Record<string, unknown>
  created_at: string
}

export interface BackendErrorResponse {
  error: {
    code: string
    message: string
  }
}
