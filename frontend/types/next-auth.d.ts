import "next-auth"
import "next-auth/jwt"
import type { DefaultSession } from "next-auth"
import type { ChangePilotPermission, ChangePilotRole } from "@/lib/auth-config"

declare module "next-auth" {
  interface Session {
    user: DefaultSession["user"] & {
      id: string
      issuer: string
      tenantScope: string
      roles: ChangePilotRole[]
      permissions: ChangePilotPermission[]
    }
    error?: "AccessTokenExpired"
  }

  interface User {
    issuer: string
    tenantScope: string
    roles: ChangePilotRole[]
    permissions: ChangePilotPermission[]
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    issuer?: string
    tenantScope?: string
    roles?: ChangePilotRole[]
    permissions?: ChangePilotPermission[]
    accessToken?: string
    accessTokenExpiresAt?: number
  }
}
