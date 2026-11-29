import { auth, signIn, signOut } from "@/auth"
import ChangePilotDashboard from "@/components/change-pilot-dashboard"
import { SignInButton } from "@/components/sign-in-button"

async function startSignIn() {
  "use server"
  await signIn("changepilot-oidc")
}

async function endSession() {
  "use server"
  await signOut({ redirectTo: "/" })
}

function SignInScreen({ expired = false }: { expired?: boolean }) {
  return (
    <main className="auth-screen">
      <section className="panel auth-card">
        <div className="brand auth-brand"><span className="brand-mark"><span/><span/><span/></span><span>change<span className="brand-strong">pilot</span></span></div>
        <p className="eyebrow">CUSTOMER CHANGE CONTROL</p>
        <h1>{expired ? "Your sign-in expired" : "Sign in to ChangePilot"}</h1>
        <p className="auth-description">Use your organization’s verified identity to access tenant-scoped change requests.</p>
        {expired && <p className="feedback feedback-error" role="alert">Your access token expired. Sign in again to continue.</p>}
        <SignInButton />
      </section>
    </main>
  )
}

export default async function Page() {
  const session = await auth()
  if (!session?.user || session.error === "AccessTokenExpired") {
    return <SignInScreen expired={session?.error === "AccessTokenExpired"} />
  }

  const identity = {
    id: session.user.id,
    tenantScope: session.user.tenantScope,
    roles: session.user.roles,
    permissions: session.user.permissions,
    name: session.user.name,
    email: session.user.email,
  }

  return <ChangePilotDashboard identity={identity} signInAction={startSignIn} signOutAction={endSession} />
}
