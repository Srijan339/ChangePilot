"use client"

import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import {
  Activity, AlertTriangle, ArrowRight, Check, CheckCircle2, ChevronRight, Clock3,
  FileClock, Flag, LayoutDashboard, LifeBuoy, Menu, Plus, RotateCcw, ShieldCheck,
  ShieldEllipsis, X, type LucideIcon,
} from "lucide-react"
import {
  applyRequest,
  createRequest,
  DashboardApiError,
  decideRequest,
  getRequest,
  getRollout,
  loadDashboardData,
  previewRequest,
  rollbackRollout,
  verifyRollout,
  type DashboardData,
} from "@/lib/change-pilot-dashboard-api"
import { actionForAuditEvent, featureNameForRollout, hasRoleAndPermission, isPendingApproval, runExclusiveAction, type DashboardIdentity } from "@/lib/change-pilot-dashboard-model"
import { isVerified, mapRollout } from "@/lib/change-pilot-mappers"
import type {
  ChangeRequestCreate,
  ChangeRequestResponse,
  PreviewResponse,
  RolloutResponse,
  RolloutVerificationResponse,
} from "@/lib/change-pilot-types"

type PageName = "Overview" | "New customer change" | "Change requests" | "Approvals" | "Active rollouts" | "Audit history"
type Tone = "green" | "blue" | "amber" | "red" | "slate"

const navigation: { label: PageName; icon: LucideIcon }[] = [
  { label: "Overview", icon: LayoutDashboard },
  { label: "New customer change", icon: Plus },
  { label: "Change requests", icon: Activity },
  { label: "Approvals", icon: ShieldEllipsis },
  { label: "Active rollouts", icon: Flag },
  { label: "Audit history", icon: FileClock },
]

function initials(value: string | null | undefined): string {
  const parts = (value ?? "").trim().split(/\s+/).filter(Boolean)
  return parts.length ? parts.slice(0, 2).map((part) => part[0]).join("").toUpperCase() : "U"
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "Not recorded"
  const date = new Date(value)
  return Number.isFinite(date.getTime())
    ? new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short" }).format(date)
    : value
}

function toneForStatus(status: string): Tone {
  if (["Verified", "ROLLED_BACK", "Restored"].includes(status)) return "green"
  if (["APPROVED", "Approved", "ACTIVE", "APPLIED", "Applied", "Ready to apply"].includes(status)) return "blue"
  if (["FAILED", "ROLLBACK_FAILED", "REJECTED", "Failed", "Rollback failed", "Rejected"].includes(status)) return "red"
  if (["PENDING_APPROVAL", "Pending approval", "APPLY_UNCERTAIN", "Apply uncertain", "ROLLBACK_PENDING", "ROLLBACK_UNCERTAIN", "APPLYING", "ROLLING_BACK", "Uncertain", "Rollback pending", "Rollback uncertain", "Applying", "Rolling back"].includes(status)) return "amber"
  return "slate"
}

function displayStatus(status: string): string {
  const labels: Record<string, string> = {
    PENDING_APPROVAL: "Pending approval",
    APPROVED: "Approved",
    REJECTED: "Rejected",
    APPLIED: "Applied",
    ACTIVE: "Applied",
    APPLYING: "Applying",
    APPLY_UNCERTAIN: "Apply uncertain",
    ROLLBACK_PENDING: "Rollback pending",
    ROLLING_BACK: "Rolling back",
    ROLLBACK_FAILED: "Rollback failed",
    ROLLBACK_UNCERTAIN: "Rollback uncertain",
    ROLLED_BACK: "Restored",
    FAILED: "Failed",
    UNCERTAIN: "Uncertain",
    SNAPSHOT_CAPTURED: "Ready to apply",
  }
  return labels[status] ?? status
}

function StatusPill({ status, tone = toneForStatus(status) }: { status: string; tone?: Tone }) {
  return <span className={`status-pill status-${tone}`}><span className="status-dot" />{status}</span>
}

function SectionHeading({ eyebrow, title, description, action }: { eyebrow?: string; title: string; description?: string; action?: React.ReactNode }) {
  return <div className="section-heading"><div>{eyebrow && <div className="eyebrow">{eyebrow}</div>}<h1>{title}</h1>{description && <p>{description}</p>}</div>{action}</div>
}

function EmptyState({ title, detail }: { title: string; detail: string }) {
  return <div className="empty-state"><CheckCircle2 size={24}/><strong>{title}</strong><span>{detail}</span></div>
}

function RequestCard({ request, onSelect, selected }: { request: ChangeRequestResponse; onSelect: (id: string) => void; selected: boolean }) {
  return <article className={`request-card ${selected ? "request-card-selected" : ""}`}>
    <div className="request-card-main">
      <span className="change-id">{request.request_id}</span>
      <h3>{request.desired_enabled ? "Enable" : "Disable"} {request.feature_name}</h3>
      <p>Tenant {request.tenant_id} · requested by {request.requester_id}</p>
      <p className="approval-reason">{request.reason}</p>
      <span className="request-card-date">Created {formatDate(request.created_at)}</span>
    </div>
    <div className="request-card-side"><StatusPill status={displayStatus(request.status)}/><button className="button button-outline" type="button" onClick={() => onSelect(request.request_id)}>View details</button></div>
  </article>
}

function RequestDetails({
  request,
  preview,
  busy,
  canPreview,
  canApprove,
  canOperate,
  onPreview,
  onDecision,
  onApply,
}: {
  request: ChangeRequestResponse
  preview: PreviewResponse | null
  busy: boolean
  canPreview: boolean
  canApprove: boolean
  canOperate: boolean
  onPreview: () => void
  onDecision: (decision: "approve" | "reject") => void
  onApply: () => void
}) {
  return <section className="panel detail-panel" aria-label="Change request details">
    <div className="panel-heading"><div><h2>Request details</h2><p>{request.request_id}</p></div><StatusPill status={displayStatus(request.status)}/></div>
    <div className="detail-grid">
      <div><span>Tenant</span><strong>{request.tenant_id}</strong></div>
      <div><span>Feature</span><strong>{request.feature_name} · #{request.feature_id}</strong></div>
      <div><span>Desired state</span><strong>{request.desired_enabled ? "Enabled" : "Disabled"}</strong></div>
      <div><span>Requested expiry</span><strong>{formatDate(request.requested_expiry_at)}</strong></div>
      <div><span>Requester</span><strong>{request.requester_id}</strong></div>
      <div><span>Identity verified</span><strong>{request.identity_verified ? "Yes" : "No"}</strong></div>
    </div>
    <p className="detail-reason">{request.reason}</p>
    {request.approval_decision && <div className="detail-evidence"><strong>{request.approval_decision.decision === "APPROVED" ? "Approved" : "Rejected"} by {request.approval_decision.approver_id}</strong><span>{request.approval_decision.reason}</span><small>{formatDate(request.approval_decision.decided_at)}</small></div>}
    <div className="detail-actions">
      {canPreview && <button className="button button-outline" type="button" disabled={busy} onClick={onPreview}>Preview request</button>}
      {canApprove && isPendingApproval(request) && <><button className="button button-outline reject-button" type="button" disabled={busy} onClick={() => onDecision("reject")}>Reject</button><button className="button button-primary" type="button" disabled={busy} onClick={() => onDecision("approve")}><Check size={14}/> Approve</button></>}
      {canOperate && request.status === "APPROVED" && <button className="button button-primary" type="button" disabled={busy} onClick={onApply}><Flag size={14}/> Apply approved request</button>}
    </div>
    {preview && <div className="preview-result" aria-live="polite"><div className="panel-heading"><div><h2>Backend preview</h2><p>Checked {formatDate(preview.previewed_at)}</p></div><StatusPill status={preview.can_apply ? "Can apply" : "Blocked"} tone={preview.can_apply ? "green" : "red"}/></div><div className="detail-grid"><div><span>Target tenant</span><strong>{preview.tenant_id}</strong></div><div><span>Feature</span><strong>{preview.feature_name} · #{preview.feature_id}</strong></div><div><span>Target baseline</span><strong>{preview.target_baseline_enabled === null || preview.target_baseline_enabled === undefined ? "Unavailable" : preview.target_baseline_enabled ? "Enabled" : "Disabled"}</strong></div><div><span>Control tenant</span><strong>{preview.control_tenant_id ?? "Not configured"}</strong></div><div><span>Control baseline</span><strong>{preview.control_baseline_enabled === null || preview.control_baseline_enabled === undefined ? "Unavailable" : preview.control_baseline_enabled ? "Enabled" : "Disabled"}</strong></div></div>{preview.blocking_reasons.length > 0 && <ul className="preview-messages">{preview.blocking_reasons.map((item) => <li key={item}>{item}</li>)}</ul>}{preview.warnings.length > 0 && <ul className="preview-messages preview-warnings">{preview.warnings.map((item) => <li key={item}>{item}</li>)}</ul>}</div>}
  </section>
}

function RolloutRows({
  rollouts,
  requests,
  verifications,
  canOperate,
  busy,
  onSelect,
  onVerify,
  onRollback,
}: {
  rollouts: RolloutResponse[]
  requests: ChangeRequestResponse[]
  verifications: Record<string, RolloutVerificationResponse>
  canOperate: boolean
  busy: boolean
  onSelect: (id: string) => void
  onVerify: (id: string) => void
  onRollback: (rollout: RolloutResponse) => void
}) {
  if (!rollouts.length) return <EmptyState title="No rollouts found" detail="The backend has not returned any rollout records for this tenant."/>
  return <div className="table-wrap"><table className="rollout-table"><thead><tr><th>Tenant / rollout</th><th>Feature</th><th>Status</th><th>Applied</th><th>Expiry</th><th>Verification</th><th>Actions</th></tr></thead><tbody>
    {rollouts.map((rollout) => {
      const mapped = mapRollout(rollout, verifications[rollout.rollout_id])
      const verification = verifications[rollout.rollout_id]
      const request = requests.find((item) => item.request_id === rollout.request_id)
      return <tr key={rollout.rollout_id}>
        <td><button className="table-link" type="button" onClick={() => onSelect(rollout.rollout_id)}><strong>{rollout.tenant_id}</strong><span className="change-id">{rollout.rollout_id}</span></button></td>
        <td>{featureNameForRollout(rollout, requests)}</td>
        <td><StatusPill status={mapped.displayState}/></td>
        <td>{formatDate(rollout.applied_at)}</td>
        <td>{formatDate(rollout.requested_expiry_at)}</td>
        <td>{verification ? <StatusPill status={isVerified(verification) ? "Verified" : `Not verified · ${verification.status}`} tone={isVerified(verification) ? "green" : "amber"}/> : <span className="muted-cell">Not checked in this session</span>}</td>
        <td><div className="row-actions">{canOperate && <button className="button button-outline" type="button" disabled={busy} onClick={() => onVerify(rollout.rollout_id)}>Verify</button>}{canOperate && request && request.status === "APPLIED" && <button className="icon-button row-action" type="button" aria-label={`Roll back rollout ${rollout.rollout_id}`} disabled={busy} onClick={() => onRollback(rollout)}><RotateCcw size={15}/></button>}</div></td>
      </tr>
    })}
  </tbody></table></div>
}

function VerificationPanel({ verification }: { verification: RolloutVerificationResponse }) {
  return <section className="panel verification-panel"><div className="panel-heading"><div><h2>Independent verification</h2><p>Evidence returned by ChangePilot</p></div><StatusPill status={isVerified(verification) ? "Verified" : `Not verified · ${displayStatus(verification.status)}`} tone={isVerified(verification) ? "green" : "amber"}/></div><div className="isolation-cards"><div className="isolation-customer"><div className="isolation-role">TARGET</div><strong>{verification.target_evaluation.tenant_id}</strong><div className="actual-state-row"><span>Expected {verification.target_evaluation.expected_enabled ? "enabled" : "disabled"}</span><StatusPill status={verification.target_evaluation.matches_expected ? "Matches" : "Mismatch"} tone={verification.target_evaluation.matches_expected ? "green" : "red"}/></div><div className="actual-state-row"><span>Observed {verification.target_evaluation.actual_enabled === null || verification.target_evaluation.actual_enabled === undefined ? "unavailable" : verification.target_evaluation.actual_enabled ? "enabled" : "disabled"}</span><span>{verification.target_evaluation.error ?? ""}</span></div></div><div className="isolation-divider"><ShieldEllipsis size={17}/><span>ISOLATION<br/>CHECK</span></div><div className="isolation-customer"><div className="isolation-role">CONTROL</div><strong>{verification.control_evaluation.tenant_id}</strong><div className="actual-state-row"><span>Expected {verification.control_evaluation.expected_enabled ? "enabled" : "disabled"}</span><StatusPill status={verification.control_evaluation.matches_expected ? "Matches" : "Mismatch"} tone={verification.control_evaluation.matches_expected ? "green" : "red"}/></div><div className="actual-state-row"><span>Observed {verification.control_evaluation.actual_enabled === null || verification.control_evaluation.actual_enabled === undefined ? "unavailable" : verification.control_evaluation.actual_enabled ? "enabled" : "disabled"}</span><span>{verification.control_evaluation.error ?? ""}</span></div></div></div><p className="verification-caption">Management verification: {verification.management_verified ? "passed" : "not passed"}. Overall verified is true only when management, target, and control checks pass.</p></section>
}

function ChangeRequestForm({ tenantScope, disabled, onCreate }: { tenantScope: string; disabled: boolean; onCreate: (payload: ChangeRequestCreate) => void }) {
  const [feature, setFeature] = useState("")
  const [enabled, setEnabled] = useState(true)
  const [reason, setReason] = useState("")
  const [expiry, setExpiry] = useState("")
  const [formError, setFormError] = useState("")

  function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setFormError("")
    if (!feature.trim() || reason.trim().length < 3 || !expiry) {
      setFormError("Enter a feature name, a reason of at least three characters, and an expiry.")
      return
    }
    const expiryDate = new Date(expiry)
    if (!Number.isFinite(expiryDate.getTime()) || expiryDate.getTime() <= Date.now()) {
      setFormError("Expiry must be a future date and time.")
      return
    }
    if (expiryDate.getTime() - Date.now() > 90 * 86_400_000) {
      setFormError("The backend allows an expiry no more than 90 days from now.")
      return
    }
    onCreate({
      feature_name: feature.trim(),
      desired_enabled: enabled,
      requested_expiry_at: expiryDate.toISOString(),
      reason: reason.trim(),
    })
  }

  return <><SectionHeading eyebrow="CHANGE CONTROL" title="New customer change" description="Create a request for your authenticated tenant. Approval and apply permissions are enforced by ChangePilot."/><div className="change-layout"><form className="panel change-form" onSubmit={submit}><div className="form-section-title"><span className="step-number">1</span><div><h2>Change details</h2><p>Request a temporary feature state for your tenant.</p></div></div><label className="form-label" htmlFor="tenant-scope">Authenticated tenant</label><input id="tenant-scope" value={tenantScope} readOnly aria-readonly="true"/><p className="field-help">Tenant scope comes from your verified sign-in and is not sent as a client-selected value.</p><label className="form-label" htmlFor="feature-name">Feature name <span className="required">*</span></label><input id="feature-name" value={feature} onChange={(event) => setFeature(event.target.value)} maxLength={150} required placeholder="Enter the backend feature name" disabled={disabled}/><label className="form-label">Desired state <span className="required">*</span></label><div className="state-selector"><button type="button" className={enabled ? "selected" : ""} disabled={disabled} onClick={() => setEnabled(true)}><span className="state-indicator on"/>Enabled</button><button type="button" className={!enabled ? "selected" : ""} disabled={disabled} onClick={() => setEnabled(false)}><span className="state-indicator off"/>Disabled</button></div><label className="form-label" htmlFor="justification">Business justification <span className="required">*</span></label><textarea id="justification" value={reason} onChange={(event) => setReason(event.target.value)} minLength={3} maxLength={1000} rows={4} required disabled={disabled} placeholder="Explain why this tenant needs the change."/><label className="form-label" htmlFor="expiry">Requested expiry <span className="required">*</span></label><input id="expiry" type="datetime-local" value={expiry} onChange={(event) => setExpiry(event.target.value)} required disabled={disabled}/>{formError && <p className="feedback feedback-error" role="alert">{formError}</p>}<div className="form-foot"><span><ShieldCheck size={15}/> Approval required before applying</span><button className="button button-primary" type="submit" disabled={disabled}><Plus size={16}/> Submit for approval</button></div></form><aside className="preview-column"><div className="panel preview-card"><div className="preview-heading"><div className="preview-heading-icon"><ShieldEllipsis size={16}/></div><div><h2>Tenant scope</h2><span>FROM VERIFIED IDENTITY</span></div></div><p className="preview-intro">The backend validates the requested feature and records a pending approval. A separate persisted-request preview is available after creation.</p><div className="security-note"><ShieldCheck size={16}/><span><strong>Credentials stay server-side</strong><br/>The browser calls only this same-origin dashboard API.</span></div></div></aside></div></>
}

function RequestList({ requests, selectedId, onSelect }: { requests: ChangeRequestResponse[]; selectedId: string | null; onSelect: (id: string) => void }) {
  if (!requests.length) return <EmptyState title="No change requests" detail="The backend returned an empty request list for this tenant."/>
  return <div className="request-list">{requests.map((request) => <RequestCard key={request.request_id} request={request} selected={selectedId === request.request_id} onSelect={onSelect}/>)}</div>
}

function AuditTable({ events, requests }: { events: DashboardData["auditEvents"]; requests: ChangeRequestResponse[] }) {
  if (!events.length) return <EmptyState title="No audit events" detail="The backend returned no audit history for this tenant."/>
  return <div className="table-wrap"><table className="audit-table"><thead><tr><th>Timestamp</th><th>Event</th><th>Request / rollout</th><th>Tenant / feature</th><th>Actor</th><th>Outcome</th></tr></thead><tbody>{events.map((event) => {
    const request = requests.find((item) => item.request_id === event.request_id)
    const feature = request?.feature_name ?? (event.feature_id ? `Feature #${event.feature_id}` : "Not recorded")
    return <tr key={event.event_id}><td className="muted-cell">{formatDate(event.created_at)}</td><td className="audit-action">{actionForAuditEvent(event.event_type)}</td><td><span className="change-id">{event.request_id ?? event.rollout_id ?? event.event_id}</span></td><td><span className="audit-customer">{event.tenant_id ?? "Tenant not recorded"}</span><span className="audit-feature">{feature}</span></td><td><span className="audit-customer">{event.actor_id ?? "Unknown actor"}</span><span className="audit-feature">{event.actor_type ?? "Actor type not recorded"}</span></td><td><StatusPill status={event.outcome} /></td></tr>
  })}</tbody></table></div>
}

export default function ChangePilotDashboard({
  identity,
  signInAction,
  signOutAction,
}: {
  identity: DashboardIdentity
  signInAction: () => Promise<void>
  signOutAction: () => Promise<void>
}) {
  const [page, setPage] = useState<PageName>("Overview")
  const [mobileMenu, setMobileMenu] = useState(false)
  const [data, setData] = useState<DashboardData | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<DashboardApiError | null>(null)
  const [selectedRequestId, setSelectedRequestId] = useState<string | null>(null)
  const [selectedRequest, setSelectedRequest] = useState<ChangeRequestResponse | null>(null)
  const [selectedRollout, setSelectedRollout] = useState<RolloutResponse | null>(null)
  const [preview, setPreview] = useState<PreviewResponse | null>(null)
  const [verifications, setVerifications] = useState<Record<string, RolloutVerificationResponse>>({})
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [toast, setToast] = useState("")
  const actionLock = useRef(false)

  const canCreate = hasRoleAndPermission(identity, "REQUESTER", "TENANT_REQUEST_CREATE")
  const canApprove = hasRoleAndPermission(identity, "APPROVER", "TENANT_APPROVE")
  const canOperate = hasRoleAndPermission(identity, "OPERATOR", "TENANT_OPERATE")
  const canPreview = identity.roles.some((role) => ["REQUESTER", "APPROVER", "OPERATOR"].includes(role))

  const refresh = useCallback(async (showSpinner = false) => {
    if (showSpinner || !data) setLoading(true)
    setLoadError(null)
    try {
      setData(await loadDashboardData())
    } catch (error) {
      setLoadError(error instanceof DashboardApiError ? error : new DashboardApiError("ChangePilot could not be reached.", 502, "BACKEND_UNAVAILABLE"))
    } finally {
      setLoading(false)
    }
  }, [data])

  useEffect(() => { void refresh(true) }, []) // Initial request only; user actions refresh explicitly.

  const notify = useCallback((message: string) => {
    setToast(message)
    window.setTimeout(() => setToast(""), 3800)
  }, [])

  const runAction = useCallback(async (key: string, action: () => Promise<void>) => {
    const result = await runExclusiveAction(actionLock, async () => {
      setBusyAction(key)
      setLoadError(null)
      try {
        await action()
      } catch (error) {
        const safe = error instanceof DashboardApiError ? error : new DashboardApiError("ChangePilot could not complete the action.", 502, "REQUEST_FAILED")
        setLoadError(safe)
        if (safe.status === 401) notify("Your sign-in expired. Sign in again to continue.")
      } finally {
        setBusyAction(null)
      }
    })
    if (!result.started) return
  }, [notify])

  const requests = data?.requests ?? []
  const rollouts = data?.rollouts ?? []
  const auditEvents = data?.auditEvents ?? []
  const pendingApprovals = useMemo(() => requests.filter(isPendingApproval), [requests])
  const userName = identity.name?.trim() || identity.email || identity.id
  const activeNav = navigation.find((item) => item.label === page)

  async function openRequest(requestId: string) {
    setSelectedRequestId(requestId)
    setSelectedRequest(null)
    setPreview(null)
    await runAction(`detail:${requestId}`, async () => setSelectedRequest(await getRequest(requestId)))
  }

  async function openRollout(rolloutId: string) {
    setSelectedRollout(null)
    await runAction(`rollout-detail:${rolloutId}`, async () => setSelectedRollout(await getRollout(rolloutId)))
  }

  async function handleCreate(payload: ChangeRequestCreate) {
    await runAction("create", async () => {
      const created = await createRequest(payload)
      setSelectedRequestId(created.request_id)
      setSelectedRequest(created)
      setPreview(null)
      setPage("Change requests")
      await refresh()
      notify(`Request ${created.request_id} created with status ${displayStatus(created.status)}.`)
    })
  }

  async function handlePreview() {
    if (!selectedRequest) return
    await runAction(`preview:${selectedRequest.request_id}`, async () => {
      const result = await previewRequest(selectedRequest.request_id)
      setPreview(result)
      notify(result.can_apply ? "Backend preview completed; the request is eligible for apply after approval." : "Backend preview completed with blocking conditions.")
    })
  }

  async function handleDecision(decision: "approve" | "reject") {
    if (!selectedRequest) return
    const reason = window.prompt(`Enter the reason to ${decision} this request:`)
    if (reason === null) return
    if (reason.trim().length < 3) {
      notify("A reason of at least three characters is required.")
      return
    }
    if (!window.confirm(`${decision === "approve" ? "Approve" : "Reject"} request ${selectedRequest.request_id}?`)) return
    await runAction(`${decision}:${selectedRequest.request_id}`, async () => {
      const updated = await decideRequest(selectedRequest.request_id, decision, reason.trim())
      setSelectedRequest(updated)
      await refresh()
      notify(`Backend recorded ${decision === "approve" ? "approval" : "rejection"} for ${updated.request_id}.`)
    })
  }

  async function handleApply() {
    if (!selectedRequest) return
    if (!window.confirm(`Apply approved request ${selectedRequest.request_id} for tenant ${selectedRequest.tenant_id}?`)) return
    await runAction(`apply:${selectedRequest.request_id}`, async () => {
      const result = await applyRequest(selectedRequest.request_id)
      setVerifications((current) => ({ ...current, [result.rollout.rollout_id]: result.verification }))
      await refresh()
      const status = displayStatus(result.rollout.status)
      notify(isVerified(result.verification)
        ? `Rollout ${result.rollout.rollout_id} applied and independently verified.`
        : `Apply returned ${status}; verification is ${result.verification.status} and is not confirmed.`)
    })
  }

  async function handleVerify(rolloutId: string) {
    await runAction(`verify:${rolloutId}`, async () => {
      const result = await verifyRollout(rolloutId)
      setVerifications((current) => ({ ...current, [rolloutId]: result }))
      await refresh()
      notify(isVerified(result) ? `Rollout ${rolloutId} is independently verified.` : `Verification returned ${result.status}; the rollout is not verified.`)
    })
  }

  async function handleRollback(rollout: RolloutResponse) {
    if (!window.confirm(`Start a rollback for rollout ${rollout.rollout_id} on tenant ${rollout.tenant_id}?`)) return
    const reason = window.prompt("Enter the rollback reason:")
    if (reason === null) return
    if (reason.trim().length < 3) {
      notify("A rollback reason of at least three characters is required.")
      return
    }
    await runAction(`rollback:${rollout.rollout_id}`, async () => {
      const result = await rollbackRollout(rollout.rollout_id, reason.trim())
      setVerifications((current) => ({ ...current, [rollout.rollout_id]: result.verification }))
      await refresh()
      notify(isVerified(result.verification)
        ? `Rollback ${rollout.rollout_id} completed and independently verified.`
        : `Rollback returned ${displayStatus(result.rollout.status)}; restoration verification is not confirmed.`)
    })
  }

  const headerAction = page === "Overview" || page === "Change requests"
    ? <button className="button button-primary" type="button" onClick={() => setPage("New customer change")} disabled={!canCreate}><Plus size={16}/> New change</button>
    : undefined

  return <div className="app-shell">
    <aside className={`sidebar ${mobileMenu ? "sidebar-open" : ""}`}>
      <div className="brand"><span className="brand-mark"><span/><span/><span/></span><span>change<span className="brand-strong">pilot</span></span><button className="mobile-close" onClick={() => setMobileMenu(false)} aria-label="Close navigation"><X size={18}/></button></div>
      <div className="workspace-select"><span className="workspace-mark">{initials(identity.tenantScope)}</span><span className="workspace-info"><strong>{identity.tenantScope}</strong><small>Authenticated tenant</small></span></div>
      <div className="nav-label">WORKSPACE</div>
      <nav aria-label="Main navigation">{navigation.map(({ label, icon: Icon }) => <button key={label} className={`nav-item ${page === label ? "nav-active" : ""}`} onClick={() => { setPage(label); setMobileMenu(false) }}><Icon size={17}/><span>{label}</span>{label === "Approvals" && pendingApprovals.length > 0 && <span className="nav-count">{pendingApprovals.length}</span>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="sidebar-help"><span className="help-icon"><LifeBuoy size={16}/></span><div><strong>Backend enforced</strong><small>Actions require permission</small></div><ShieldCheck size={15}/></div><form action={signOutAction}><button className="profile" type="submit"><span className="profile-avatar">{initials(userName)}</span><span className="profile-info"><strong>{userName}</strong><small>{identity.roles.join(", ") || "No role"} · Sign out</small></span><ChevronRight size={18}/></button></form></div>
    </aside>
    <div className="mobile-scrim" onClick={() => setMobileMenu(false)} />
    <div className="main-shell">
      <header className="topbar"><div className="topbar-left"><button className="mobile-menu-button" onClick={() => setMobileMenu(true)} aria-label="Open navigation"><Menu size={19}/></button><div className="breadcrumb">Workspace <ChevronRight size={14}/><strong>{activeNav?.label ?? page}</strong></div></div><div className="topbar-actions"><span className="authenticated-label"><span className="authenticated-dot"/>Tenant-scoped session</span><span className="topbar-divider"/><span className="profile-avatar">{initials(userName)}</span></div></header>
      <main className="main-content">
        <SectionHeading eyebrow="CHANGE CONTROL" title={page} description={page === "Overview" ? `Live tenant data for ${identity.tenantScope}.` : undefined} action={headerAction}/>
        {loadError && <div className="feedback feedback-error" role="alert"><AlertTriangle size={16}/><span>{loadError.status === 401 ? "Your sign-in expired. Sign in again to continue." : loadError.status === 403 ? loadError.message : loadError.message}</span>{loadError.status === 401 ? <form action={signInAction}><button className="button button-outline" type="submit">Sign in again</button></form> : <button className="button button-outline" type="button" disabled={loading} onClick={() => void refresh(true)}>Retry</button>}</div>}
        {loading && !data ? <div className="panel loading-panel" role="status">Loading tenant-scoped ChangePilot data…</div> : null}
        {!loading && !data && loadError ? <div className="panel"><EmptyState title="Live data is unavailable" detail="No sample data is shown when authentication or the backend is unavailable."/></div> : null}
        {data && <>
          {page === "Overview" && <>
            <div className="connection-banner"><span className="connection-mark"><Flag size={15}/></span><div><strong>ChangePilot API data</strong><span>Requests, rollouts, and audit entries were read through the authenticated backend connection.</span></div><button className="text-button" type="button" disabled={loading} onClick={() => void refresh(true)}>Refresh</button></div>
            <div className="metric-grid metric-grid-ops">{[
              { label: "Requests loaded", value: requests.length, detail: "Up to 500 tenant requests", icon: Activity, tone: "indigo" },
              { label: "Pending approvals", value: pendingApprovals.length, detail: "Backend status: PENDING_APPROVAL", icon: Clock3, tone: "amber" },
              { label: "Rollouts returned", value: rollouts.length, detail: "Persisted backend records", icon: Flag, tone: "blue" },
              { label: "Audit entries loaded", value: auditEvents.length, detail: "Most recent 200 entries", icon: FileClock, tone: "green" },
            ].map(({ label, value, detail, icon: Icon, tone }) => <article className="metric-card" key={label}><div className="metric-top"><span className={`metric-icon metric-${tone}`}><Icon size={17}/></span><span className="metric-live-label">LIVE API</span></div><div className="metric-value">{value}</div><div className="metric-label">{label}</div><div className={`metric-foot ${tone}`}><span>{detail}</span></div></article>)}</div>
            <section className="panel lifecycle-panel"><div className="lifecycle-heading"><div><h2>Change workflow</h2><p>Request, preview, approval, apply, independent verification, expiry, and restoration are recorded by the backend.</p></div><span className="verification-neutral"><Clock3 size={13}/> NO SYNTHETIC PROGRESS</span></div><div className="lifecycle-track">{["Request", "Preview", "Approval", "Apply", "Verify", "Expiry", "Restore", "Verify again"].map((step, index) => <div className="lifecycle-step" key={step}><span className="lifecycle-node">{index + 1}</span><span>{step}</span>{index < 7 && <span className="lifecycle-connector"/>}</div>)}</div></section>
            <section className="panel rollout-panel"><div className="panel-heading"><div><h2>Recent rollouts</h2><p>Persisted state and current-session verification evidence</p></div><button className="text-button" type="button" onClick={() => setPage("Active rollouts")}>All rollouts <ArrowRight size={14}/></button></div><RolloutRows rollouts={rollouts.slice(0, 5)} requests={requests} verifications={verifications} canOperate={canOperate} busy={busyAction !== null} onSelect={(id) => { setPage("Active rollouts"); void openRollout(id) }} onVerify={(id) => void handleVerify(id)} onRollback={(rollout) => void handleRollback(rollout)}/></section>
            <div className="overview-grid"><section className="panel activity-panel"><div className="panel-heading"><div><h2>Recent audit activity</h2><p>Events returned by the backend</p></div><button className="text-button" type="button" onClick={() => setPage("Audit history")}>View audit <ArrowRight size={14}/></button></div>{auditEvents.length ? <div className="activity-list">{auditEvents.slice(0, 5).map((event) => <div className="activity-row" key={event.event_id}><span className="activity-mark mark-request"><FileClock size={13}/></span><div className="activity-copy"><strong>{actionForAuditEvent(event.event_type)}</strong><span>{event.tenant_id ?? "Tenant not recorded"} · {event.actor_id ?? "Actor not recorded"}</span></div><time>{formatDate(event.created_at)}</time></div>)}</div> : <EmptyState title="No recent events" detail="No audit records were returned."/>}</section><section className="panel approvals-panel"><div className="panel-heading"><div><h2>Needs your attention</h2><p>Pending requests in this tenant</p></div><span className="counter-badge">{pendingApprovals.length}</span></div>{pendingApprovals.length ? <div className="attention-list">{pendingApprovals.slice(0, 3).map((request) => <div className="attention-item" key={request.request_id}><span className="avatar avatar-violet">{initials(request.requester_id)}</span><div className="attention-copy"><div className="primary-cell">{request.tenant_id}</div><div className="secondary-cell">{request.feature_name} · {request.request_id}</div></div><button className="subtle-arrow" type="button" onClick={() => { setPage("Approvals"); void openRequest(request.request_id) }} aria-label={`Review ${request.request_id}`}><ChevronRight size={17}/></button></div>)}</div> : <EmptyState title="No pending approvals" detail="No requests currently have PENDING_APPROVAL status."/>}<button className="panel-footer-link" type="button" onClick={() => setPage("Approvals")}>Review pending requests <ArrowRight size={14}/></button></section></div>
          </>}
          {page === "New customer change" && <>{canCreate ? <ChangeRequestForm tenantScope={identity.tenantScope} disabled={busyAction !== null} onCreate={(payload) => void handleCreate(payload)}/> : <div className="panel"><EmptyState title="Request creation is not authorized" detail="Your verified identity does not include TENANT_REQUEST_CREATE."/></div>}</>}
          {page === "Change requests" && <><div className="panel list-panel"><div className="panel-heading"><div><h2>Change requests</h2><p>Actual request status and attribution from the backend.</p></div><button className="button button-outline" type="button" disabled={loading} onClick={() => void refresh(true)}>Refresh</button></div><RequestList requests={requests} selectedId={selectedRequestId} onSelect={(id) => void openRequest(id)}/></div>{selectedRequest && <RequestDetails request={selectedRequest} preview={preview} busy={busyAction !== null} canPreview={canPreview} canApprove={canApprove} canOperate={canOperate} onPreview={() => void handlePreview()} onDecision={(decision) => void handleDecision(decision)} onApply={() => void handleApply()}/ >}{selectedRequest?.rollout_id && verifications[selectedRequest.rollout_id] && <VerificationPanel verification={verifications[selectedRequest.rollout_id]}/>}</>}
          {page === "Approvals" && <><div className="approval-stats"><div><span className="stat-circle amber"><Clock3 size={17}/></span><span><strong>{pendingApprovals.length}</strong><small>Pending review</small></span></div><div><span className="stat-circle slate"><Activity size={17}/></span><span><strong>{requests.length}</strong><small>Requests returned</small></span></div></div><section className="panel approval-panel"><div className="panel-heading"><div><h2>Pending requests</h2><p>Approval and rejection are recorded by the backend.</p></div></div>{canApprove ? <RequestList requests={pendingApprovals} selectedId={selectedRequestId} onSelect={(id) => void openRequest(id)}/> : <EmptyState title="Approval permission required" detail="Your identity does not include TENANT_APPROVE. Requests remain visible only through backend-authorized reads."/>}</section>{selectedRequest && <RequestDetails request={selectedRequest} preview={preview} busy={busyAction !== null} canPreview={canPreview} canApprove={canApprove} canOperate={canOperate} onPreview={() => void handlePreview()} onDecision={(decision) => void handleDecision(decision)} onApply={() => void handleApply()}/>}</>}
          {page === "Active rollouts" && <><section className="panel rollout-full"><div className="panel-heading"><div><h2>Customer rollouts <span className="inline-count">{rollouts.length}</span></h2><p>Applied, uncertain, rollback, and verification states come from backend responses.</p></div><button className="button button-outline" type="button" disabled={loading} onClick={() => void refresh(true)}>Refresh</button></div><RolloutRows rollouts={rollouts} requests={requests} verifications={verifications} canOperate={canOperate} busy={busyAction !== null} onSelect={(id) => void openRollout(id)} onVerify={(id) => void handleVerify(id)} onRollback={(rollout) => void handleRollback(rollout)}/></section>{selectedRollout && <section className="panel detail-panel"><div className="panel-heading"><div><h2>Rollout details</h2><p>{selectedRollout.rollout_id}</p></div><StatusPill status={displayStatus(selectedRollout.status)}/></div><div className="detail-grid"><div><span>Tenant</span><strong>{selectedRollout.tenant_id}</strong></div><div><span>Request</span><strong>{selectedRollout.request_id ?? "Not linked"}</strong></div><div><span>Feature</span><strong>{featureNameForRollout(selectedRollout, requests)} · #{selectedRollout.feature_id}</strong></div><div><span>Expiry</span><strong>{formatDate(selectedRollout.requested_expiry_at)}</strong></div><div><span>Applied</span><strong>{formatDate(selectedRollout.applied_at)}</strong></div><div><span>Operation phase</span><strong>{selectedRollout.operation_phase ?? "Not recorded"}</strong></div></div>{canOperate && <div className="detail-actions"><button className="button button-outline" type="button" disabled={busyAction !== null} onClick={() => void handleVerify(selectedRollout.rollout_id)}>Verify / reconcile status</button>{requests.find((item) => item.request_id === selectedRollout.request_id)?.status === "APPLIED" && <button className="button button-outline reject-button" type="button" disabled={busyAction !== null} onClick={() => void handleRollback(selectedRollout)}><RotateCcw size={14}/> Roll back</button>}</div>}</section>}{selectedRollout && verifications[selectedRollout.rollout_id] && <VerificationPanel verification={verifications[selectedRollout.rollout_id]}/>}</>}
          {page === "Audit history" && <><div className="panel audit-panel"><div className="panel-heading"><div><h2>Audit history</h2><p>Immutable event attribution and timestamps returned by the backend.</p></div><button className="button button-outline" type="button" disabled={loading} onClick={() => void refresh(true)}>Refresh</button></div><div className="audit-topline"><span><span className="audit-led"/> LIVE BACKEND RECORDS</span><span>{auditEvents.length} entries · limited to 200</span></div><AuditTable events={auditEvents} requests={requests}/><div className="audit-integrity"><ShieldCheck size={16}/><span>Actor, outcome, tenant, and timestamp values are shown from persisted backend audit records. No client-generated history is added.</span></div></div></>}
        </>}
      </main>
      <footer className="main-footer"><span>© 2026 ChangePilot</span><span><span className="footer-status"/> Authenticated tenant · {identity.tenantScope} <span className="footer-divider">·</span> API responses are authoritative</span></footer>
    </div>
    {toast && <div role="status" className="toast"><CheckCircle2 size={17}/>{toast}</div>}
  </div>
}
