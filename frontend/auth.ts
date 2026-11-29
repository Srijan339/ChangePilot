import NextAuth from "next-auth"
import type { OIDCConfig } from "next-auth/providers"
import { loadAuthEnvironment } from "@/lib/auth-config"
import { publicSessionIdentity, validateOidcIdentity } from "@/lib/auth-claims"

export const authEnvironment = loadAuthEnvironment()

const oidcProvider: OIDCConfig<Record<string, unknown>> = {
  id: "changepilot-oidc",
  name: "Organization SSO",
  type: "oidc",
  issuer: authEnvironment.oidcIssuer,
  clientId: authEnvironment.oidcClientId,
  clientSecret: authEnvironment.oidcClientSecret,
  authorization: {
    params: {
      scope: "openid profile email",
      ...(authEnvironment.oidcAudience ? { audience: authEnvironment.oidcAudience } : {}),
    },
  },
  checks: ["pkce", "state", "nonce"],
  idToken: true,
  profile(profile) {
    const identity = validateOidcIdentity(profile, authEnvironment)
    return {
      id: identity.subject,
      name: identity.name ?? identity.subject,
      email: identity.email ?? null,
      issuer: identity.issuer,
      tenantScope: identity.tenantScope,
      roles: identity.roles,
      permissions: identity.permissions,
    }
  },
}

const secure = authEnvironment.secureCookies
const cookiePrefix = secure ? "__Secure-" : ""
const cookieOptions = { httpOnly: true, sameSite: "lax" as const, path: "/", secure }

export const { handlers, auth, signIn, signOut } = NextAuth({
  secret: authEnvironment.authSecret,
  trustHost: true,
  useSecureCookies: secure,
  session: {
    strategy: "jwt",
    maxAge: authEnvironment.sessionMaxAgeSeconds,
    updateAge: 0,
  },
  cookies: {
    sessionToken: { name: `${cookiePrefix}authjs.session-token`, options: cookieOptions },
    callbackUrl: { name: `${cookiePrefix}authjs.callback-url`, options: cookieOptions },
    csrfToken: {
      name: `${secure ? "__Host-" : ""}authjs.csrf-token`,
      options: cookieOptions,
    },
    pkceCodeVerifier: {
      name: `${cookiePrefix}authjs.pkce.code_verifier`,
      options: { ...cookieOptions, maxAge: 900 },
    },
    state: { name: `${cookiePrefix}authjs.state`, options: { ...cookieOptions, maxAge: 900 } },
    nonce: { name: `${cookiePrefix}authjs.nonce`, options: cookieOptions },
  },
  providers: [oidcProvider],
  callbacks: {
    jwt({ token, user, account }) {
      if (account) {
        if (
          account.provider !== oidcProvider.id ||
          typeof account.access_token !== "string" ||
          !Number.isFinite(account.expires_at)
        ) {
          throw new Error("OIDC provider did not return a valid bearer token and expiry.")
        }
        if (!user?.issuer || !user.tenantScope) {
          throw new Error("Validated OIDC identity claims are missing.")
        }
        token.accessToken = account.access_token
        token.accessTokenExpiresAt = account.expires_at
        token.issuer = user.issuer
        token.tenantScope = user.tenantScope
        token.roles = [...user.roles]
        token.permissions = [...user.permissions]
        token.sub = user.id
      }
      return token
    },
    session({ session, token }) {
      if (
        typeof token.sub !== "string" ||
        typeof token.issuer !== "string" ||
        typeof token.tenantScope !== "string" ||
        !Array.isArray(token.roles) ||
        !Array.isArray(token.permissions)
      ) {
        throw new Error("Validated OIDC session claims are missing.")
      }
      session.user = {
        ...session.user,
        ...publicSessionIdentity({
          subject: token.sub,
          issuer: token.issuer,
          tenantScope: token.tenantScope,
          roles: token.roles,
          permissions: token.permissions,
          name: session.user?.name ?? undefined,
          email: session.user?.email ?? undefined,
        }),
        email: session.user?.email ?? null,
      }
      if (!token.accessTokenExpiresAt || token.accessTokenExpiresAt * 1000 <= Date.now()) {
        session.error = "AccessTokenExpired"
      }
      // Access and refresh tokens are intentionally omitted from the public session.
      return session
    },
  },
})
