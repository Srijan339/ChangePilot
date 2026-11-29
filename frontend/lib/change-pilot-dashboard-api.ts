import type {
  AuditEventResponse,
  ChangeRequestCreate,
  ChangeRequestResponse,
  PreviewResponse,
  RolloutExecutionResponse,
  RolloutResponse,
  RolloutVerificationResponse,
} from "@/lib/change-pilot-types"

export class DashboardApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message)
    this.name = "DashboardApiError"
  }
}

type ApiErrorBody = { error?: { code?: unknown; message?: unknown } }

async function apiRequest<T>(path: string, method: "GET" | "POST" = "GET", body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api/change-pilot/${path}`, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
  } catch {
    throw new DashboardApiError("ChangePilot is temporarily unavailable.", 502, "BACKEND_UNAVAILABLE")
  }

  if (!response.ok) {
    let errorBody: ApiErrorBody = {}
    try {
      errorBody = (await response.json()) as ApiErrorBody
    } catch {
      // The BFF normally returns structured errors; never expose an unparsed body.
    }
    const code = typeof errorBody.error?.code === "string" ? errorBody.error.code : "REQUEST_FAILED"
    const safeMessage = typeof errorBody.error?.message === "string"
      ? errorBody.error.message
      : response.status === 401
        ? "Your sign-in has expired. Sign in again to continue."
        : response.status === 403
          ? "You do not have permission to perform this action."
          : "ChangePilot could not complete the request."
    throw new DashboardApiError(safeMessage, response.status, code)
  }

  if (response.status === 204) return undefined as T
  try {
    return (await response.json()) as T
  } catch {
    throw new DashboardApiError("ChangePilot returned an unreadable response.", 502, "INVALID_RESPONSE")
  }
}

export function getRequests(): Promise<ChangeRequestResponse[]> {
  return apiRequest("requests?limit=500")
}

export function getRequest(requestId: string): Promise<ChangeRequestResponse> {
  return apiRequest(`requests/${encodeURIComponent(requestId)}`)
}

export function createRequest(payload: ChangeRequestCreate): Promise<ChangeRequestResponse> {
  return apiRequest("requests", "POST", payload)
}

export function previewRequest(requestId: string): Promise<PreviewResponse> {
  return apiRequest(`requests/${encodeURIComponent(requestId)}/preview`, "POST", {})
}

export function decideRequest(
  requestId: string,
  decision: "approve" | "reject",
  reason: string,
): Promise<ChangeRequestResponse> {
  return apiRequest(`requests/${encodeURIComponent(requestId)}/${decision}`, "POST", { reason })
}

export function applyRequest(requestId: string): Promise<RolloutExecutionResponse> {
  return apiRequest(`requests/${encodeURIComponent(requestId)}/apply`, "POST", {})
}

export function getRollouts(): Promise<RolloutResponse[]> {
  return apiRequest("rollouts")
}

export function getRollout(rolloutId: string): Promise<RolloutResponse> {
  return apiRequest(`rollouts/${encodeURIComponent(rolloutId)}`)
}

export function verifyRollout(rolloutId: string): Promise<RolloutVerificationResponse> {
  return apiRequest(`rollouts/${encodeURIComponent(rolloutId)}/verify`, "POST", {})
}

export function rollbackRollout(rolloutId: string, reason: string): Promise<RolloutExecutionResponse> {
  return apiRequest(`rollouts/${encodeURIComponent(rolloutId)}/rollback`, "POST", {
    reason,
    confirm_rollback: true,
  })
}

export function getAuditEvents(): Promise<AuditEventResponse[]> {
  return apiRequest("audit?limit=200")
}

export interface DashboardData {
  requests: ChangeRequestResponse[]
  rollouts: RolloutResponse[]
  auditEvents: AuditEventResponse[]
}

export async function loadDashboardData(): Promise<DashboardData> {
  const [requests, rollouts, auditEvents] = await Promise.all([
    getRequests(),
    getRollouts(),
    getAuditEvents(),
  ])
  return { requests, rollouts, auditEvents }
}
