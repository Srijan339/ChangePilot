"use client"

import { signIn } from "next-auth/react"

export function SignInButton({
  className = "button button-primary auth-button",
  label = "Continue with organization SSO",
}: {
  className?: string
  label?: string
}) {
  return (
    <button
      className={className}
      type="button"
      onClick={() => void signIn("changepilot-oidc")}
    >
      {label}
    </button>
  )
}
