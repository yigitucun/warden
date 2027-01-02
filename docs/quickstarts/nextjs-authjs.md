# Next.js (App Router) + Auth.js v5 Quickstart

Integrate a Next.js App Router application with Warden using OpenID Connect (Authorization Code Flow with PKCE) and Auth.js v5 (`next-auth@5`).

## 1. Warden Endpoint Reference

Replace `<realm>` with your realm slug (for example, `acme`). For production, replace `http://localhost:8080` with your `WARDEN_PUBLIC_URL` (for example, `https://auth.example.com`).

| Purpose | URL |
| --- | --- |
| Issuer | `http://localhost:8080/realms/<realm>` |
| OIDC Discovery | `http://localhost:8080/realms/<realm>/.well-known/openid-configuration` |
| RFC 8414 Metadata | `http://localhost:8080/.well-known/oauth-authorization-server/realms/<realm>` |
| JWKS | `http://localhost:8080/realms/<realm>/oauth2/jwks` |
| Authorization | `http://localhost:8080/realms/<realm>/oauth2/authorize` |
| Token | `http://localhost:8080/realms/<realm>/oauth2/token` |
| UserInfo | `http://localhost:8080/realms/<realm>/userinfo` |
| RP-Initiated Logout | `http://localhost:8080/realms/<realm>/connect/logout` |

> Warden serves JWKS at `<issuer>/oauth2/jwks` (not `/.well-known/jwks.json`). Using `issuer` lets Auth.js discover all endpoints automatically.

## 2. Create a `Regular Web` Client in Warden

In the Warden Admin Console, select your realm and create a new OAuth2 client:

- **Application Type**: `Regular Web` (`REGULAR_WEB`)
- **Grant Type**: `authorization_code` (enable `refresh_token` if you need offline refresh)
- **Authentication Method**: `client_secret_basic` (or `client_secret_post`)
- **Redirect URI**: `http://localhost:3000/api/auth/callback/warden`
- **Post-Logout Redirect URI**: `http://localhost:3000`
- **Scopes**: `openid`, `profile`, `email` (optionally add `groups` to emit the `groups` claim, or enable **Include groups claim** on the client)

Copy the generated **Client ID** and **Client Secret**.

## 3. Install Auth.js v5 and Configure Environment Variables

```bash
npm install next-auth@beta
```

Create `.env.local` in your Next.js project root:

```dotenv
AUTH_SECRET=replace-with-openssl-rand-base64-32
WARDEN_ISSUER=http://localhost:8080/realms/acme
WARDEN_CLIENT_ID=your-client-id
WARDEN_CLIENT_SECRET=your-client-secret
```

## 4. Configure `auth.ts`

Create `auth.ts` (or `src/auth.ts`) with a custom OIDC provider pointing to Warden. This maps Warden's real token claims (`roles`, `permissions`, `org_id`, `org_name`, `org_roles`) onto the Auth.js JWT and session:

```ts
import NextAuth, { type DefaultSession } from "next-auth"

declare module "next-auth" {
  interface Session {
    idToken?: string
    user: {
      roles: string[]
      permissions: string[]
      orgId?: string
      orgName?: string
      orgRoles: string[]
    } & DefaultSession["user"]
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    idToken?: string
    roles?: string[]
    permissions?: string[]
    orgId?: string
    orgName?: string
    orgRoles?: string[]
  }
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  const payload = token.split(".")[1]
  if (!payload) return {}
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))
}

export const { handlers, signIn, signOut, auth } = NextAuth({
  providers: [
    {
      id: "warden",
      name: "Warden",
      type: "oidc",
      issuer: process.env.WARDEN_ISSUER,
      clientId: process.env.WARDEN_CLIENT_ID,
      clientSecret: process.env.WARDEN_CLIENT_SECRET,
      authorization: {
        params: {
          scope: "openid profile email",
          // Optional: scope login to a specific organization
          // organization: "org_example",
        },
      },
      checks: ["pkce", "state"],
    },
  ],
  callbacks: {
    async jwt({ token, account, profile }) {
      if (account) {
        token.idToken = account.id_token

        // Warden always emits `roles` on ID/Access tokens and UserInfo.
        // `org_id`, `org_name`, and `org_roles` appear when an organization context is granted.
        token.roles = Array.isArray(profile?.roles) ? (profile.roles as string[]) : []
        token.orgId = typeof profile?.org_id === "string" ? profile.org_id : undefined
        token.orgName = typeof profile?.org_name === "string" ? profile.org_name : undefined
        token.orgRoles = Array.isArray(profile?.org_roles) ? (profile.org_roles as string[]) : []

        // Warden emits `permissions` ONLY on Access Tokens (never on ID Tokens by default),
        // and only when the user has at least one effective permission.
        const accessClaims = account.access_token ? decodeJwtPayload(account.access_token) : {}
        token.permissions = Array.isArray(accessClaims.permissions)
          ? (accessClaims.permissions as string[])
          : []
      }
      return token
    },
    async session({ session, token }) {
      session.idToken = token.idToken
      session.user.roles = token.roles ?? []
      session.user.permissions = token.permissions ?? []
      session.user.orgId = token.orgId
      session.user.orgName = token.orgName
      session.user.orgRoles = token.orgRoles ?? []
      return session
    },
  },
})
```

> **Note on `permissions` and `groups`:**
> - `roles` is always included on ID Tokens, Access Tokens, and UserInfo.
> - `permissions` is included **only on Access Tokens** when the user has at least 1 effective permission (never added to ID Tokens by default). Note: if you request an RFC 8707 `resource` intended for a separate backend API, treat the access token as opaque on the frontend unless your server is the intended audience.
> - `groups` is included only if the `groups` scope is requested (and allowed on the client) or **Include groups claim** is enabled on the client.

Expose the Auth.js route handler at `app/api/auth/[...nextauth]/route.ts`:

```ts
import { handlers } from "@/auth"

export const { GET, POST } = handlers
```

## 5. Sign In and Read Session in a Server Component

```tsx
import { auth, signIn } from "@/auth"

export default async function HomePage() {
  const session = await auth()

  if (!session) {
    return (
      <form
        action={async () => {
          "use server"
          await signIn("warden")
        }}
      >
        <button type="submit">Sign in with Warden</button>
      </form>
    )
  }

  return (
    <main>
      <p>Signed in as {session.user.email ?? session.user.name}</p>
      <p>Roles: {session.user.roles.join(", ") || "none"}</p>
      <p>Permissions: {session.user.permissions.join(", ") || "none"}</p>
      {session.user.orgId && (
        <p>
          Organization: {session.user.orgName} ({session.user.orgId}) —{" "}
          {session.user.orgRoles.join(", ")}
        </p>
      )}
    </main>
  )
}
```

## 6. RP-Initiated Logout

Auth.js `signOut()` clears the local session cookie only. To also terminate the user's SSO session in Warden, redirect to `<issuer>/connect/logout` with `id_token_hint` and `post_logout_redirect_uri` (must match the **Post-Logout Redirect URI** registered on the client):

```ts
"use server"

import { redirect } from "next/navigation"
import { auth, signOut } from "@/auth"

export async function logoutFromWarden() {
  const session = await auth()
  const issuer = process.env.WARDEN_ISSUER!
  const postLogoutRedirectUri = "http://localhost:3000"

  const logoutUrl = new URL(`${issuer}/connect/logout`)
  logoutUrl.searchParams.set("post_logout_redirect_uri", postLogoutRedirectUri)
  if (session?.idToken) {
    logoutUrl.searchParams.set("id_token_hint", session.idToken)
  }

  await signOut({ redirect: false })
  redirect(logoutUrl.toString())
}
```
