# React + Vite SPA (PKCE) Quickstart

Integrate a browser-based Single-Page Application (React + Vite) with Warden using the Authorization Code Flow with PKCE (`S256`) and [`oidc-client-ts`](https://github.com/authts/oidc-client-ts).

## 1. Warden Endpoint Reference

Replace `<realm>` with your realm slug (for example, `acme`). For production, replace `http://localhost:8080` with your `WARDEN_PUBLIC_URL` (for example, `https://auth.example.com`).

| Purpose | URL | CORS Behavior |
| --- | --- | --- |
| OIDC Discovery | `http://localhost:8080/realms/<realm>/.well-known/openid-configuration` | `*` (`GET`, `HEAD`, `OPTIONS`) |
| RFC 8414 Metadata | `http://localhost:8080/.well-known/oauth-authorization-server/realms/<realm>` | `*` (`GET`, `HEAD`, `OPTIONS`) |
| JWKS | `http://localhost:8080/realms/<realm>/oauth2/jwks` | `*` (`GET`, `HEAD`, `OPTIONS`) |
| Token | `http://localhost:8080/realms/<realm>/oauth2/token` | Strictly enforces **Allowed Web Origins** |
| UserInfo | `http://localhost:8080/realms/<realm>/userinfo` | Strictly enforces **Allowed Web Origins** |
| Revocation | `http://localhost:8080/realms/<realm>/oauth2/revoke` | Strictly enforces **Allowed Web Origins** |
| Introspection | `http://localhost:8080/realms/<realm>/oauth2/introspect` | Strictly enforces **Allowed Web Origins** |
| Device Authorization | `http://localhost:8080/realms/<realm>/oauth2/device_authorization` | Strictly enforces **Allowed Web Origins** |
| RP-Initiated Logout | `http://localhost:8080/realms/<realm>/connect/logout` | Top-level browser redirect |

> **Important CORS rule:** Public metadata and JWKS endpoints allow `*` automatically. Protocol endpoints (`/oauth2/token`, `/userinfo`, `/oauth2/revoke`, `/oauth2/introspect`, and `/oauth2/device_authorization`) **strictly reject browser requests** unless the exact origin (`scheme://host[:port]`, without trailing slash) is registered in **Allowed Web Origins** on a client in the realm.

## 2. Create an `SPA` Public Client in Warden

In the Warden Admin Console, select your realm and create a new OAuth2 client:

- **Application Type**: `SPA` (`SPA`)
- **Authentication Method**: `none` (public client — no client secret)
- **Require PKCE**: enabled (`S256`)
- **Grant Types**: `authorization_code` (add `refresh_token` if you want silent token renewal)
- **Redirect URI**: `http://localhost:5173/callback`
- **Post-Logout Redirect URI**: `http://localhost:5173`
- **Allowed Web Origins**: `http://localhost:5173`
- **Scopes**: `openid`, `profile`, `email` (optionally `offline_access` if using refresh tokens, and `groups` for group claims)

## 3. Install `oidc-client-ts` and Configure Vite Env

```bash
npm install oidc-client-ts
```

Create `.env.local`:

```dotenv
VITE_WARDEN_ISSUER=http://localhost:8080/realms/acme
VITE_WARDEN_CLIENT_ID=your-spa-client-id
VITE_APP_ORIGIN=http://localhost:5173
```

## 4. Configure `UserManager`

Create `src/auth/userManager.ts`:

```ts
import { UserManager, WebStorageStateStore } from "oidc-client-ts"

const origin = import.meta.env.VITE_APP_ORIGIN ?? window.location.origin

export const userManager = new UserManager({
  authority: import.meta.env.VITE_WARDEN_ISSUER,
  client_id: import.meta.env.VITE_WARDEN_CLIENT_ID,
  redirect_uri: `${origin}/callback`,
  post_logout_redirect_uri: origin,
  response_type: "code", // Authorization Code + PKCE (S256 is enabled by default)
  scope: "openid profile email",
  // Store tokens in sessionStorage (or omit userStore to keep in memory only)
  userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  automaticSilentRenew: true,
  extraQueryParams: {
    // Optional: request an RFC 8707 audience-scoped access token for your backend API.
    // The Resource Server must be registered in Warden and granted to this client.
    // resource: "https://api.example.com",
    //
    // Optional: scope authentication to a specific organization.
    // organization: "org_example",
  },
})
```

### Calling a Protected API with RFC 8707 `resource`

When `resource` is set to a registered Resource Server identifier (for example, `https://api.example.com`), Warden validates both the target resource and any requested API scopes at `/oauth2/authorize` and `/oauth2/token`, then sets the Access Token's `aud` claim to that resource server's audience (and applies its configured token TTL if set):

```ts
extraQueryParams: {
  resource: "https://api.example.com",
}
```

> When `resource` is specified, any non-OIDC scope in `scope` must be an allowed API scope on that Resource Server. OIDC scopes (`openid`, `profile`, `email`, `address`, `phone`, `offline_access`, `groups`) must be registered on the client.

## 5. Login, Callback, UserInfo, Refresh, and Logout

### Start Login

```ts
import { userManager } from "./auth/userManager"

export async function login() {
  await userManager.signinRedirect()
}
```

### Handle `/callback`

```tsx
import { useEffect, useState } from "react"
import { userManager } from "./auth/userManager"

export function CallbackPage({ onComplete }: { onComplete: () => void }) {
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    userManager
      .signinRedirectCallback()
      .then(() => onComplete())
      .catch((err) => setError(err instanceof Error ? err.message : "Sign-in failed"))
  }, [onComplete])

  if (error) return <p role="alert">Login error: {error}</p>
  return <p>Completing sign-in...</p>
}
```

### Read User, Call UserInfo, and Call Your API

```ts
import { userManager } from "./auth/userManager"

export async function getProfileAndCallApi() {
  const user = await userManager.getUser()
  if (!user || user.expired) {
    return null
  }

  // Claims from the ID token (`roles`, optional `groups`, `org_id`, `org_name`, `org_roles`)
  const roles = (user.profile.roles as string[] | undefined) ?? []

  // Fetch fresh claims from /userinfo (requires Allowed Web Origins on the client)
  const userInfoRes = await fetch(`${import.meta.env.VITE_WARDEN_ISSUER}/userinfo`, {
    headers: { Authorization: `Bearer ${user.access_token}` },
  })
  const userInfo = await userInfoRes.json()

  // Call your resource server with the Bearer access token
  const apiRes = await fetch("https://api.example.com/me", {
    headers: { Authorization: `Bearer ${user.access_token}` },
  })

  return { roles, userInfo, apiData: await apiRes.json() }
}
```

### Refresh Tokens

With `refresh_token` enabled on the client and `offline_access` granted (or `automaticSilentRenew: true`), `oidc-client-ts` rotates refresh tokens automatically via `/oauth2/token`:

```ts
const refreshedUser = await userManager.signinSilent()
```

### RP-Initiated Logout

```ts
import { userManager } from "./auth/userManager"

export async function logout() {
  // Redirects to <issuer>/connect/logout with id_token_hint and post_logout_redirect_uri
  await userManager.signoutRedirect()
}
```

## 6. Troubleshooting CORS Errors

If the browser reports a CORS failure on `/oauth2/token` or `/userinfo`:

1. Confirm **Allowed Web Origins** on the client contains the exact origin (for example, `http://localhost:5173` — matching scheme, host, and port, with no path).
2. Confirm you are not sending cookies (`credentials: "include"`): Warden's OAuth2 CORS configuration sets `allowCredentials: false` and expects Bearer headers only.
3. Verify your issuer URL matches `<scheme>://<host>/realms/<realm>` with no trailing slash.
