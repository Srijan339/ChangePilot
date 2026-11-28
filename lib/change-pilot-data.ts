export type RolloutStatus = "Verified" | "Applied" | "Failed" | "Pending" | "Expired" | "Restored"

export type Rollout = {
  id: string
  customer: string
  initials: string
  feature: string
  state: string
  applied: string
  startTime?: string
  expiry: string
  status: RolloutStatus
  tone: "green" | "blue" | "amber" | "red" | "slate"
}

export type Approval = {
  id: string
  requester: string
  customer: string
  initials: string
  feature: string
  change: string
  requested: string
  reason: string
  expiry: string
}

export type Activity = {
  title: string
  detail: string
  time: string
  kind: "verified" | "approved" | "applied" | "request" | "restored"
}

export type AuditEvent = {
  id: string
  timestamp: string
  changeId: string
  customer: string
  feature: string
  action: string
  previousState: string
  newState: string
  outcome: "Verified" | "Pending" | "Failed" | "Recorded"
}

export type DashboardStats = {
  totalRequests: number
  pendingApprovals: number
  activeRollouts: number
  expiringSoon: number
  successfulReversions: number
  approvalsThisMonth: number
  rejectionsThisMonth: number
  failedVerifications: number
}

// Clearly labelled sample records. Replace this provider with server-side data once an API is available.
const demoRollouts: Rollout[] = [
  { id: "CHG-2481", customer: "Northstar Labs", initials: "NL", feature: "Advanced Analytics", state: "Enabled", applied: "Today, 10:42 AM", expiry: "Dec 18, 2026", status: "Verified", tone: "green" },
  { id: "CHG-2479", customer: "Acme Financial", initials: "AF", feature: "New Dashboard", state: "Enabled", applied: "Today, 9:18 AM", expiry: "Dec 15, 2026", status: "Applied", tone: "blue" },
  { id: "CHG-2474", customer: "Vertex Health", initials: "VH", feature: "AI Summaries", state: "Disabled", applied: "Yesterday, 4:06 PM", expiry: "Dec 12, 2026", status: "Failed", tone: "red" },
  { id: "CHG-2468", customer: "Meridian Group", initials: "MG", feature: "Bulk Export", state: "Enabled", applied: "Yesterday, 2:30 PM", expiry: "Dec 10, 2026", status: "Verified", tone: "green" },
]

const demoApprovals: Approval[] = [
  { id: "REQ-089", requester: "Olivia Chen", customer: "Acme Financial", initials: "AF", feature: "New Dashboard", change: "Enable", requested: "12 min ago", reason: "Give the customer early access to the redesigned dashboard during their quarterly evaluation.", expiry: "Dec 18, 2026" },
  { id: "REQ-088", requester: "Marcus Lee", customer: "Pioneer Retail", initials: "PR", feature: "Smart Search", change: "Enable", requested: "48 min ago", reason: "Validate search relevance with the customer support team before a wider release.", expiry: "Dec 20, 2026" },
  { id: "REQ-086", requester: "Sam Rivera", customer: "Vertex Health", initials: "VH", feature: "AI Summaries", change: "Disable", requested: "2 hours ago", reason: "Pause access while the customer reviews the updated data-retention workflow.", expiry: "Dec 12, 2026" },
]

const demoActivity: Activity[] = [
  { title: "Target customer verified", detail: "Advanced Analytics · Northstar Labs", time: "10:45 AM", kind: "verified" },
  { title: "Change applied", detail: "Advanced Analytics · Northstar Labs", time: "10:42 AM", kind: "applied" },
  { title: "Approval granted", detail: "Advanced Analytics · Northstar Labs", time: "10:39 AM", kind: "approved" },
  { title: "Change requested", detail: "Advanced Analytics · Northstar Labs", time: "10:31 AM", kind: "request" },
]

const demoAuditEvents: AuditEvent[] = [
  { id: "evt-01", timestamp: "Today, 10:45:12 AM", changeId: "CHG-2481", customer: "Northstar Labs", feature: "Advanced Analytics", action: "Target customer verified", previousState: "Disabled", newState: "Enabled", outcome: "Verified" },
  { id: "evt-02", timestamp: "Today, 10:44:36 AM", changeId: "CHG-2481", customer: "Acme Financial", feature: "Advanced Analytics", action: "Unrelated customer isolation check", previousState: "Disabled", newState: "Disabled", outcome: "Verified" },
  { id: "evt-03", timestamp: "Today, 10:42:08 AM", changeId: "CHG-2481", customer: "Northstar Labs", feature: "Advanced Analytics", action: "Change applied", previousState: "Disabled", newState: "Enabled", outcome: "Recorded" },
  { id: "evt-04", timestamp: "Today, 10:39:51 AM", changeId: "CHG-2481", customer: "Northstar Labs", feature: "Advanced Analytics", action: "Approval granted", previousState: "Pending", newState: "Approved", outcome: "Recorded" },
  { id: "evt-05", timestamp: "Today, 10:35:10 AM", changeId: "CHG-2481", customer: "Northstar Labs", feature: "Advanced Analytics", action: "Change preview generated", previousState: "—", newState: "Preview ready", outcome: "Recorded" },
  { id: "evt-06", timestamp: "Today, 10:31:22 AM", changeId: "CHG-2481", customer: "Northstar Labs", feature: "Advanced Analytics", action: "Request created", previousState: "—", newState: "Pending", outcome: "Recorded" },
  { id: "evt-07", timestamp: "Nov 27, 2026 · 2:30 PM", changeId: "CHG-2468", customer: "Meridian Group", feature: "Bulk Export", action: "Change expired", previousState: "Enabled", newState: "Expired", outcome: "Recorded" },
  { id: "evt-08", timestamp: "Nov 27, 2026 · 2:31 PM", changeId: "CHG-2468", customer: "Meridian Group", feature: "Bulk Export", action: "Previous configuration restored", previousState: "Enabled", newState: "Disabled", outcome: "Recorded" },
  { id: "evt-09", timestamp: "Nov 27, 2026 · 2:34 PM", changeId: "CHG-2468", customer: "Meridian Group", feature: "Bulk Export", action: "Restoration verification", previousState: "Disabled", newState: "Disabled", outcome: "Verified" },
]

export const demoDashboardStats: DashboardStats = {
  totalRequests: 128,
  pendingApprovals: demoApprovals.length,
  activeRollouts: demoRollouts.filter((rollout) => ["Verified", "Applied"].includes(rollout.status)).length,
  expiringSoon: 3,
  successfulReversions: 12,
  approvalsThisMonth: 18,
  rejectionsThisMonth: 2,
  failedVerifications: demoRollouts.filter((rollout) => rollout.status === "Failed").length,
}

export interface ChangePilotDataService {
  getRollouts(): Rollout[]
  getApprovals(): Approval[]
  getActivity(): Activity[]
  getAuditEvents(): AuditEvent[]
  getStats(): DashboardStats
}

export const demoChangePilotService: ChangePilotDataService = {
  getRollouts() { return demoRollouts },
  getApprovals() { return demoApprovals },
  getActivity() { return demoActivity },
  getAuditEvents() { return demoAuditEvents },
  getStats() { return demoDashboardStats },
}
