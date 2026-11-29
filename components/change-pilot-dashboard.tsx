"use client"

import { useEffect, useState } from "react"
import {
  Activity as ActivityIcon, AlertTriangle, ArrowDownRight, ArrowRight, Bell, Check,
  CheckCircle2, ChevronDown, ChevronRight, CircleHelp, Clock3, Command, FileClock, Filter,
  Flag, LayoutDashboard, LifeBuoy, Menu, MoreHorizontal, Plus, Search, Settings2, ShieldCheck,
  ShieldEllipsis, SlidersHorizontal, Sparkles, X, RotateCcw, type LucideIcon,
} from "lucide-react"
import { demoChangePilotService, type Activity, type Approval, type AuditEvent, type Rollout, type RolloutStatus } from "@/lib/change-pilot-data"

const navigation: { label: string; icon: LucideIcon; count?: string }[] = [
  { label: "Overview", icon: LayoutDashboard },
  { label: "New customer change", icon: Plus },
  { label: "Approvals", icon: ShieldEllipsis },
  { label: "Active rollouts", icon: Flag },
  { label: "Audit history", icon: FileClock },
]

const customers = ["Northstar Labs", "Acme Financial", "Vertex Health", "Meridian Group", "Pioneer Retail"]
const features = ["Advanced Analytics", "New Dashboard", "AI Summaries", "Bulk Export", "Smart Search"]

function Avatar({ initials, color = "blue" }: { initials: string; color?: string }) {
  return <span className={`avatar avatar-${color}`}>{initials}</span>
}

function StatusPill({ status, tone }: { status: string; tone: Rollout["tone"] }) {
  return <span className={`status-pill status-${tone}`}><span className="status-dot" />{status}</span>
}

function SectionHeading({ eyebrow, title, description, action }: { eyebrow?: string; title: string; description?: string; action?: React.ReactNode }) {
  return <div className="section-heading"><div>{eyebrow && <div className="eyebrow">{eyebrow}</div>}<h1>{title}</h1>{description && <p>{description}</p>}</div>{action}</div>
}

function formatExpiryDisplay(expiry: string) {
  return /^\d{4}-\d{2}-\d{2}T/.test(expiry) ? formatDateTimeValue(expiry) : expiry
}

function remainingDuration(expiry: string) {
  const days = Math.ceil((new Date(expiry).getTime() - Date.now()) / 86_400_000)
  if (!Number.isFinite(days)) return "—"
  if (days < 0) return "Expired"
  if (days === 0) return "< 1 day"
  return `${days} days`
}

function RolloutTable({ rows, onRestore }: { rows: Rollout[]; onRestore: (id: string) => void }) {
  return <div className="table-wrap"><table><thead><tr><th>Customer</th><th>Feature</th><th>Current state</th><th>Started / applied</th><th>Expiry</th><th>Remaining</th><th>Verification</th><th aria-label="Actions" /></tr></thead><tbody>{rows.map((row) => <tr key={row.id}><td><div className="customer-cell"><Avatar initials={row.initials} /><div><div className="primary-cell">{row.customer}</div><div className="secondary-cell change-id">{row.id}</div></div></div></td><td className="feature-cell">{row.feature}</td><td><span className="state-label"><span className={`state-indicator ${row.state === "Enabled" ? "on" : "off"}`} />{row.state}</span></td><td className="muted-cell">{row.startTime ? formatDateTimeValue(row.startTime) : row.applied}</td><td className="muted-cell">{formatExpiryDisplay(row.expiry)}</td><td className="remaining-cell">{remainingDuration(row.expiry)}</td><td><StatusPill status={row.status} tone={row.tone} /></td><td><button className="icon-button row-action" aria-label={`Restore ${row.customer}`} onClick={() => onRestore(row.id)}><RotateCcw size={15} /></button></td></tr>)}</tbody></table></div>
}

function Overview({ rollouts, approvals, activity, onNavigate, onRestore, onNotify }: { rollouts: Rollout[]; approvals: Approval[]; activity: Activity[]; onNavigate: (value: string) => void; onRestore: (id: string) => void; onNotify: (message: string) => void }) {
  const stats = demoChangePilotService.getStats()
  const metrics = [
    { label: "Total change requests", value: String(stats.totalRequests), delta: "All-time sample", icon: ActivityIcon, tone: "indigo" },
    { label: "Pending approvals", value: String(approvals.length), delta: "Awaiting review", icon: Clock3, tone: "amber" },
    { label: "Active rollouts", value: String(stats.activeRollouts), delta: "Demo records", icon: Flag, tone: "blue" },
    { label: "Expiring soon", value: String(stats.expiringSoon), delta: "Within 7 days · sample", icon: AlertTriangle, tone: "amber" },
    { label: "Successful reversions", value: String(stats.successfulReversions), delta: "Historical demo total", icon: RotateCcw, tone: "green" },
    { label: "Failed verifications", value: String(stats.failedVerifications), delta: "Requires attention · demo", icon: AlertTriangle, tone: "red" },
  ]
  return <>
    <SectionHeading eyebrow="SATURDAY, NOVEMBER 28, 2026" title="Good morning, Alex" description="Controlled customer changes. Verified outcomes." action={<button className="button button-primary" onClick={() => onNavigate("New customer change")}><Plus size={16} /> New change</button>} />
    <div className="demo-banner"><span className="demo-icon"><Sparkles size={15} /></span><div><strong>Demo workspace</strong><span>All figures and records are illustrative. No changes are sent to Flagsmith.</span></div><span className="demo-tag">SAMPLE DATA</span></div>
    <div className="metric-grid metric-grid-ops">{metrics.map(({ label, value, delta, icon: Icon, tone }) => <article className="metric-card" key={label}><div className="metric-top"><span className={`metric-icon metric-${tone}`}><Icon size={17} /></span><span className="metric-demo-label">DEMO</span></div><div className="metric-value">{value}</div><div className="metric-label">{label}</div><div className={`metric-foot ${tone}`}><span>{delta}</span></div></article>)}</div>
    <div className="flagsmith-status"><div className="flagsmith-mark"><Flag size={16}/></div><div className="flagsmith-copy"><strong>Flagsmith</strong><span>Feature flag infrastructure</span></div><span className="connection-state"><i/>Not connected in demo</span><button className="text-button" onClick={() => onNotify("Demo mode only: no Flagsmith credentials or live connection are configured.")}>Connection details <ChevronRight size={14}/></button></div>
    <LifecycleStrip />
    <IsolationComparison />
    <div className="overview-grid"><section className="panel activity-panel"><div className="panel-heading"><div><h2>Recent activity</h2><p>Latest demo events across the workspace</p></div><button className="text-button" onClick={() => onNavigate("Audit history")}>View audit <ArrowRight size={14} /></button></div><div className="activity-list">{activity.map((item, index) => <ActivityRow key={`${item.title}-${index}`} item={item} last={index === activity.length - 1} />)}</div></section>
      <section className="panel approvals-panel"><div className="panel-heading"><div><h2>Needs your attention</h2><p>Requests waiting for approval</p></div><span className="counter-badge">{approvals.length}</span></div><div className="attention-list">{approvals.slice(0, 2).map((item) => <div className="attention-item" key={item.id}><Avatar initials={item.initials} color="violet"/><div className="attention-copy"><div className="primary-cell">{item.customer}</div><div className="secondary-cell">{item.change} {item.feature}</div></div><button className="subtle-arrow" onClick={() => onNavigate("Approvals")} aria-label={`Review ${item.id}`}><ChevronRight size={17}/></button></div>)}</div><button className="panel-footer-link" onClick={() => onNavigate("Approvals")}>Review all pending requests <ArrowRight size={14}/></button></section></div>
    <section className="panel rollout-panel"><div className="panel-heading"><div><h2>Customer rollout status</h2><p>Applied and verified are tracked as separate states</p></div><button className="text-button" onClick={() => onNavigate("Active rollouts")}>All rollouts <ArrowRight size={14}/></button></div><RolloutTable rows={rollouts.slice(0, 4)} onRestore={onRestore} /></section>
  </>
}

function LifecycleStrip() {
  const steps = ["Request", "Preview", "Approval", "Apply", "Verify", "Expire", "Revert", "Verify again"]
  return <section className="panel lifecycle-panel"><div className="lifecycle-heading"><div><h2>Rollout lifecycle</h2><p>Illustrative workflow only — not progress for a specific change.</p></div><span className="demo-tag">ILLUSTRATIVE WORKFLOW</span></div><div className="lifecycle-track">{steps.map((step, index) => <div className={`lifecycle-step ${index < 4 ? "lifecycle-complete" : index === 4 ? "lifecycle-current" : ""}`} key={step}><span className="lifecycle-node">{index < 4 ? <Check size={12}/> : index + 1}</span><span>{step}</span>{index < steps.length - 1 && <span className="lifecycle-connector"/>}</div>)}</div></section>
}

function IsolationComparison() {
  return <section className="panel isolation-panel"><div className="lifecycle-heading"><div><h2>Customer isolation check</h2><p>Expected states are examples. Actual results require an independent backend verification.</p></div><span className="verification-neutral"><Clock3 size={13}/> NOT VERIFIED</span></div><div className="isolation-cards"><IsolationCustomer role="TARGET CUSTOMER" customer="Acme Corp" tenant="acme-corp" expected="ENABLED" tone="enabled"/><div className="isolation-divider"><ShieldEllipsis size={17}/><span>ISOLATION<br/>BOUNDARY</span></div><IsolationCustomer role="CONTROL CUSTOMER" customer="Northstar AI" tenant="northstar-ai" expected="DISABLED" tone="disabled"/></div><div className="isolation-disclaimer"><CircleHelp size={14}/> Demo scenario only. Actual state has not been queried; no customer has been verified.</div></section>
}

function IsolationCustomer({ role, customer, tenant, expected, tone }: { role: string; customer: string; tenant: string; expected: string; tone: "enabled" | "disabled" }) {
  return <article className="isolation-customer"><div className="isolation-role">{role}</div><div className="isolation-customer-heading"><Avatar initials={customer.split(" ").map((part) => part[0]).join("")} color={tone === "enabled" ? "blue" : "violet"}/><div><strong>{customer}</strong><span>Tenant ID: {tenant}</span></div></div><div className="isolation-state-row"><span>Expected feature state</span><strong className={`expected-state expected-${tone}`}>{expected}</strong></div><div className="actual-state-row"><span>Actual verified result</span><span className="actual-pending"><Clock3 size={13}/> Awaiting backend evidence</span></div></article>
}


function ActivityRow({ item, last }: { item: Activity; last?: boolean }) {
  const icon = item.kind === "verified" ? <Check size={13}/> : item.kind === "applied" ? <Flag size={13}/> : item.kind === "approved" ? <ShieldCheck size={13}/> : item.kind === "restored" ? <RotateCcw size={13}/> : <Plus size={13}/>
  return <div className={`activity-row ${last ? "last" : ""}`}><span className={`activity-mark mark-${item.kind}`}>{icon}</span><div className="activity-copy"><strong>{item.title}</strong><span>{item.detail}</span></div><time>{item.time}</time></div>
}

function toLocalDateTimeValue(date: Date) {
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
}

function formatDateTimeValue(value: string) {
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return value
  return new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short" }).format(date)
}

function NewChange({ onSubmit }: { onSubmit: (rollout: Rollout, justification: string) => void }) {
  const [customer, setCustomer] = useState("")
  const [feature, setFeature] = useState("")
  const [state, setState] = useState("Enabled")
  const [justification, setJustification] = useState("")
  const [startTime, setStartTime] = useState("")
  const [expiryTime, setExpiryTime] = useState("")
  const [submitted, setSubmitted] = useState(false)

  useEffect(() => {
    const now = new Date()
    const expiry = new Date(now)
    expiry.setDate(expiry.getDate() + 7)
    setStartTime(toLocalDateTimeValue(now))
    setExpiryTime(toLocalDateTimeValue(expiry))
  }, [])

  const submit = (event: React.FormEvent) => {
    event.preventDefault()
    if (!customer || !feature || !startTime || !expiryTime || justification.trim().length < 12) return
    onSubmit({ id: `CHG-${2500 + Math.floor(Math.random() * 400)}`, customer, initials: customer.split(" ").map((part) => part[0]).join("").slice(0, 2), feature, state, applied: "Not applied", startTime, expiry: expiryTime, status: "Pending", tone: "amber" }, justification)
    setSubmitted(true)
  }
  return <><SectionHeading eyebrow="CHANGE CONTROL" title="New customer change" description="Request a scoped feature change. Changes require approval before they can be applied."/><div className="change-layout"><form className="panel change-form" onSubmit={submit}><div className="form-section-title"><span className="step-number">1</span><div><h2>Change details</h2><p>Define the customer and feature state you want to change.</p></div></div><label className="form-label" htmlFor="customer">Customer / tenant <span className="required">*</span></label><select id="customer" value={customer} onChange={(e) => setCustomer(e.target.value)} required><option value="">Select a customer</option>{customers.map((item) => <option key={item}>{item}</option>)}</select><label className="form-label" htmlFor="feature">Feature flag <span className="required">*</span></label><select id="feature" value={feature} onChange={(e) => setFeature(e.target.value)} required><option value="">Choose a feature</option>{features.map((item) => <option key={item}>{item}</option>)}</select><label className="form-label">Desired state <span className="required">*</span></label><div className="state-selector"><button type="button" className={state === "Enabled" ? "selected" : ""} onClick={() => setState("Enabled")}><span className="state-indicator on"/>Enabled</button><button type="button" className={state === "Disabled" ? "selected" : ""} onClick={() => setState("Disabled")}><span className="state-indicator off"/>Disabled</button></div><label className="form-label" htmlFor="justification">Business justification <span className="required">*</span></label><textarea id="justification" placeholder="Explain why this customer needs this change and the expected outcome…" value={justification} onChange={(e) => setJustification(e.target.value)} required minLength={12} rows={4}/><div className="field-help">Be specific. Your rationale will be included in the audit record.</div><label className="form-label" htmlFor="start-time">Start time <span className="required">*</span></label><input id="start-time" type="datetime-local" value={startTime} onChange={(event) => setStartTime(event.target.value)} required/><label className="form-label" htmlFor="expiry">Requested expiry <span className="required">*</span></label><input id="expiry" type="datetime-local" value={expiryTime} min={startTime} onChange={(event) => setExpiryTime(event.target.value)} required/><div className="form-foot"><span><ShieldCheck size={15}/> Approval required before applying</span><button className="button button-primary" type="submit"><Plus size={16}/> Submit for approval</button></div>{submitted && <div className="success-note" role="status"><CheckCircle2 size={16}/> Demo request submitted. Awaiting approval.</div>}</form>
    <aside className="preview-column"><div className="panel preview-card"><div className="preview-heading"><div className="preview-heading-icon"><SlidersHorizontal size={16}/></div><div><h2>Change preview</h2><span>MOCK PREVIEW</span></div></div><p className="preview-intro">Review the impact before submitting this request.</p><div className="preview-facts"><Fact label="Target customer" value={customer || "Select a customer"} icon={<ShieldCheck size={15}/>} /><Fact label="Feature" value={feature || "Choose a feature"} icon={<Flag size={15}/>} /><div className="preview-fact"><div><span className="fact-icon"><ActivityIcon size={15}/></span><span className="fact-label">State transition</span></div><div className="state-transition"><span className="state-indicator off"/>Disabled <ArrowRight size={13}/><span className={`state-indicator ${state === "Enabled" ? "on" : "off"}`}/>{state}</div></div><Fact label="Planned start" value={startTime ? formatDateTimeValue(startTime) : "Set start time"} icon={<ActivityIcon size={15}/>} /><Fact label="Planned expiry" value={expiryTime ? formatDateTimeValue(expiryTime) : "Set expiry time"} icon={<Clock3 size={15}/>} /></div><div className="impact-box"><div className="impact-head"><ShieldEllipsis size={15}/> Customer isolation</div><p>Preview checks will compare the target customer against unrelated tenants before and after the change.</p><div className="impact-proof"><span><CheckCircle2 size={14}/> 1 target customer</span><span><CheckCircle2 size={14}/> 4 isolation checks</span></div></div><div className="preview-foot"><CircleHelp size={14}/> Preview is illustrative demo data, not a live Flagsmith evaluation.</div></div><div className="security-note"><ShieldCheck size={16}/><span><strong>Credentials stay server-side</strong><br/>This frontend never connects directly to Flagsmith.</span></div></aside></div></>
}
function Fact({ label, value, icon }: { label: string; value: string; icon: React.ReactNode }) { return <div className="preview-fact"><div><span className="fact-icon">{icon}</span><span className="fact-label">{label}</span></div><strong>{value}</strong></div> }

function Approvals({ approvals, onDecision }: { approvals: Approval[]; onDecision: (id: string, approved: boolean) => void }) {
  const stats = demoChangePilotService.getStats()
  return <><SectionHeading eyebrow="CHANGE CONTROL" title="Approvals" description="Review customer-specific requests before they are applied." action={<button className="button button-outline"><FileClock size={15}/> Approval history</button>}/><div className="approval-stats"><div><span className="stat-circle amber"><Clock3 size={17}/></span><span><strong>{approvals.length}</strong><small>Pending review</small></span></div><div><span className="stat-circle green"><CheckCircle2 size={17}/></span><span><strong>{stats.approvalsThisMonth}</strong><small>Approved this month · demo</small></span></div><div><span className="stat-circle slate"><X size={17}/></span><span><strong>{stats.rejectionsThisMonth}</strong><small>Declined this month · demo</small></span></div></div><section className="panel approval-panel"><div className="panel-heading"><div><h2>Pending requests</h2><p>Each approval is scoped to a single customer and feature.</p></div><button className="filter-button"><Filter size={15}/> Filter</button></div>{approvals.length ? <div className="approval-list">{approvals.map((item) => <article className="approval-item" key={item.id}><Avatar initials={item.initials} color="violet"/><div className="approval-main"><div className="approval-top"><span className="change-id">{item.id}</span><span className="requested-time"><Clock3 size={13}/>{item.requested}</span></div><h3>{item.change} <span className="feature-inline">{item.feature}</span></h3><p>For <strong>{item.customer}</strong> · requested by {item.requester}</p><p className="approval-reason">“{item.reason}”</p><div className="approval-detail"><ShieldCheck size={14}/> Isolation preview required after apply <span>·</span> Expires {item.expiry}</div></div><div className="approval-actions"><button className="button button-outline reject-button" onClick={() => onDecision(item.id, false)}>Reject</button><button className="button button-primary" onClick={() => onDecision(item.id, true)}><Check size={15}/> Approve</button></div></article>)}</div> : <div className="empty-state"><CheckCircle2 size={24}/><strong>All caught up</strong><span>No pending requests need review.</span></div>}</section><div className="notice-box"><ShieldCheck size={17}/><span><strong>Approval is not an apply action.</strong> Approving records intent. The backend must still apply the change and independently verify customer isolation.</span></div></>
}

function ActiveRollouts({ rollouts, onRestore }: { rollouts: Rollout[]; onRestore: (id: string) => void }) {
  const [filter, setFilter] = useState("All changes")
  const filtered = filter === "All changes" ? rollouts : rollouts.filter((item) => item.status === filter)
  return <><SectionHeading eyebrow="CUSTOMER CHANGES" title="Active rollouts" description="Track applied state separately from independent verification." action={<button className="button button-primary"><DownloadIcon/> Export</button>}/><div className="rollout-toolbar"><div className="search-box"><Search size={16}/><input aria-label="Search rollouts" placeholder="Search customers or features"/></div><select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter by status"><option>All changes</option>{["Verified", "Applied", "Failed", "Pending", "Expired", "Restored"].map((item) => <option key={item}>{item}</option>)}</select><button className="filter-button"><Filter size={15}/> Filters</button></div><section className="panel rollout-full"><div className="panel-heading"><div><h2>Customer changes <span className="inline-count">{filtered.length}</span></h2><p>Verification is independent of the apply response.</p></div><button className="icon-button" aria-label="More rollout options"><MoreHorizontal size={18}/></button></div><RolloutTable rows={filtered} onRestore={onRestore}/></section><div className="notice-box"><AlertTriangle size={17}/><span><strong>Applied does not mean verified.</strong> A successful write response is not proof of customer-specific behavior. Verify the target and unrelated customers independently.</span></div></>
}
function DownloadIcon() { return <ArrowDownRight size={15}/> }

function AuditHistory() {
  const events = demoChangePilotService.getAuditEvents()
  return <><SectionHeading eyebrow="COMPLIANCE" title="Audit history" description="A structured, time-ordered record of customer-specific change events." action={<button className="button button-outline"><DownloadIcon/> Export log</button>}/><div className="audit-toolbar"><div className="search-box"><Search size={16}/><input aria-label="Search audit log" placeholder="Search by customer, feature or change ID"/></div><button className="filter-button"><Filter size={15}/> All events <ChevronDown size={14}/></button><button className="filter-button"><Clock3 size={15}/> Last 30 days <ChevronDown size={14}/></button></div><section className="panel audit-panel"><div className="audit-topline"><span><span className="demo-led"/> DEMO AUDIT RECORDS · NOT FROM A LIVE BACKEND</span><span>{events.length} sample events</span></div><div className="table-wrap"><table className="audit-table"><thead><tr><th>Timestamp</th><th>Change ID</th><th>Customer / feature</th><th>Action</th><th>Previous state</th><th>New state</th><th>Outcome</th></tr></thead><tbody>{events.map((event: AuditEvent) => <tr key={event.id}><td className="muted-cell">{event.timestamp}</td><td className="change-id">{event.changeId}</td><td><span className="audit-customer">{event.customer}</span><span className="audit-feature">{event.feature}</span></td><td className="audit-action">{event.action}</td><td><span className="state-token">{event.previousState}</span></td><td><span className="state-token">{event.newState}</span></td><td><StatusPill status={event.outcome} tone={event.outcome === "Verified" ? "green" : event.outcome === "Failed" ? "red" : event.outcome === "Pending" ? "amber" : "slate"}/></td></tr>)}</tbody></table></div><div className="audit-integrity"><ShieldCheck size={16}/><span>Sample timeline only. Production audit entries must be immutable and server-generated. “Verified” rows here are mock records, not fresh backend confirmation.</span></div></section></>
}

export default function ChangePilotDashboard() {
  const [page, setPage] = useState("Overview")
  const [mobileMenu, setMobileMenu] = useState(false)
  const [rollouts, setRollouts] = useState<Rollout[]>(() => demoChangePilotService.getRollouts())
  const [approvals, setApprovals] = useState<Approval[]>(() => demoChangePilotService.getApprovals())
  const [activity, setActivity] = useState<Activity[]>(() => demoChangePilotService.getActivity())
  const [toast, setToast] = useState("")
  const notify = (message: string) => { setToast(message); window.setTimeout(() => setToast(""), 3200) }
  const restore = (id: string) => { setRollouts((items) => items.map((item) => item.id === id ? { ...item, status: "Restored" as RolloutStatus, tone: "slate" } : item)); notify(`Demo restore requested for ${id}. No backend action was performed.`) }
  const decision = (id: string, approved: boolean) => { setApprovals((items) => items.filter((item) => item.id !== id)); notify(`${id} ${approved ? "approved" : "rejected"} in demo mode.`) }
  const handleNewChangeSubmit = (item: Rollout, justification: string) => {
    setRollouts((items) => [item, ...items])
    const approval: Approval = {
      id: `REQ-${Math.floor(Math.random() * 9000) + 1000}`,
      requester: "Alex Morgan",
      customer: item.customer,
      initials: item.initials,
      feature: item.feature,
      change: item.state,
      requested: "Just now",
      reason: justification,
      expiry: item.expiry,
    }
    setApprovals((items) => [approval, ...items])
    notify(`Demo change request ${item.id} submitted for approval. No backend action was performed.`)
  }
  const currentNav = navigation.find((item) => item.label === page)
  return <div className="app-shell"><aside className={`sidebar ${mobileMenu ? "sidebar-open" : ""}`}><div className="brand"><span className="brand-mark"><span/><span/><span/></span><span>change<span className="brand-strong">pilot</span></span><button className="mobile-close" onClick={() => setMobileMenu(false)} aria-label="Close navigation"><X size={18}/></button></div><div className="workspace-select"><span className="workspace-mark">A</span><span className="workspace-info"><strong>Acme Organization</strong><small>Enterprise plan</small></span><ChevronDown size={15}/></div><div className="nav-label">WORKSPACE</div><nav aria-label="Main navigation">{navigation.map(({ label, icon: Icon }) => <button key={label} className={`nav-item ${page === label ? "nav-active" : ""}`} onClick={() => { setPage(label); setMobileMenu(false) }}><Icon size={17}/><span>{label}</span>{label === "Approvals" && approvals.length > 0 && <span className="nav-count">{approvals.length}</span>}</button>)}</nav><div className="sidebar-bottom"><div className="sidebar-help"><span className="help-icon"><LifeBuoy size={16}/></span><div><strong>Need a hand?</strong><small>Visit our help center</small></div><ChevronRight size={15}/></div><button className="profile"><span className="profile-avatar">AM</span><span className="profile-info"><strong>Alex Morgan</strong><small>Admin</small></span><MoreHorizontal size={18}/></button></div></aside><div className="mobile-scrim" onClick={() => setMobileMenu(false)} />
    <div className="main-shell"><header className="topbar"><div className="topbar-left"><button className="mobile-menu-button" onClick={() => setMobileMenu(true)} aria-label="Open navigation"><Menu size={19}/></button><div className="breadcrumb">Workspace <ChevronRight size={14}/><strong>{currentNav?.label || page}</strong></div></div><div className="topbar-actions"><div className="command-search"><Search size={15}/><span>Search anything...</span><kbd><Command size={11}/> K</kbd></div><button className="topbar-icon" aria-label="Notifications"><Bell size={17}/><i/></button><span className="topbar-divider"/><button className="topbar-icon" aria-label="Settings"><Settings2 size={17}/></button><Avatar initials="AM" color="blue"/></div></header><main className="main-content">{page === "Overview" && <Overview rollouts={rollouts} approvals={approvals} activity={activity} onNavigate={setPage} onRestore={restore} onNotify={notify}/ >}{page === "New customer change" && <NewChange onSubmit={handleNewChangeSubmit}/ >}{page === "Approvals" && <Approvals approvals={approvals} onDecision={decision}/ >}{page === "Active rollouts" && <ActiveRollouts rollouts={rollouts} onRestore={restore}/ >}{page === "Audit history" && <AuditHistory/>}</main><footer className="main-footer"><span>© 2026 ChangePilot</span><span><span className="footer-status"/> Demo environment <span className="footer-divider">·</span> Powered by Flagsmith</span></footer></div>{toast && <div role="status" className="toast"><CheckCircle2 size={17}/>{toast}</div>}</div>
}


