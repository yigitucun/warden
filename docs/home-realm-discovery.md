# Home Realm Discovery (Identifier-First Login) Guide

Home Realm Discovery (HRD, added in `V54`) enables an **identifier-first two-step login** flow that routes users to their organization's enterprise SSO provider based on a verified email domain — without exposing local user existence or unverified domains.

## Enabling Home Realm Discovery per Realm

HRD is **disabled by default** (`home_realm_discovery_enabled = false`) for backward compatibility. You can enable it through any of Warden's three configuration surfaces:

### 1. Admin Console UI

1. Open **Admin Console** → select the target realm → **Settings** (`/admin/realms/{realm}`).
2. In the **Self-Service & Access** section, enable **Home Realm Discovery (Identifier-First Login)** and click **Save**.

### 2. Admin REST API

Update the realm via `PATCH /api/v1/realms/{realm}` (or set it during `POST /api/v1/realms`):

```json
{
  "selfService": {
    "homeRealmDiscoveryEnabled": true
  }
}
```

### 3. Declarative Realm Export / Import (`RealmConfigDocument`)

Set `homeRealmDiscoveryEnabled` under `realm.selfService` in your exported or startup-imported JSON/YAML realm configuration:

```yaml
realm:
  slug: acme
  selfService:
    homeRealmDiscoveryEnabled: true
```

## Organization Prerequisites

For an email domain (e.g. `alice@acme.com`) to trigger organization SSO routing in a realm:

1. **Verified domain with discovery enabled:** Add `acme.com` under **Organizations → `<Org>` → Domains**, verify ownership via DNS TXT (`status = 'VERIFIED'`), and enable **Organization Discovery** (`discovery_enabled = TRUE`). Lookups use the `V54` partial index `idx_org_domains_realm_lower_domain_verified` on `(realm_id, LOWER(domain)) WHERE status = 'VERIFIED'`.
2. **Enabled SSO connection:** Link at least one enabled external OIDC/OAuth2 Identity Provider connection to that organization (and ensure it is permitted by both the realm and the pending OAuth2 client's connection policy).
3. **Client application access:** If the login originated from an OAuth2 client with organization context enabled (`loginExperience != INDIVIDUALS`), the client must be allowed by the organization's application policy (`isApplicationAllowed`).

## Login Flow & Routing Policy (`HomeRealmDiscoveryService`)

When `home_realm_discovery_enabled = true`:

1. **Step 1 (`GET /realms/{realm}/login` → `pages/login_identifier`):** Prompts for an email or username (`identifier`, max 254 chars, control characters rejected) and pre-fills `login_hint` from a saved OAuth2 authorization request if present.
2. **Discovery (`POST /realms/{realm}/login/discover`):** Rate-limited under the `auth` bucket. `HomeRealmDiscoveryService.discover(...)` intersects the pending OAuth2 client's effective connection policy with the matched organization's connections and produces one of three deterministic outcomes:

| Outcome | Trigger Condition | User Experience |
| --- | --- | --- |
| **`DIRECT_SSO_REDIRECT`** | Verified, discovery-enabled org domain matches **and** the intersected policy has **exactly 1** enabled SSO provider **and** local password & passkey are both disabled (`!localPasswordAllowed && !localPasskeyAllowed`). | Immediately redirects (`302`) to `/realms/{realm}/broker/{alias}/login` with session-bound `PendingHomeRealmLogin` (forwarding `login_hint` to the upstream OIDC IdP), applies org context when applicable, and records a `HOME_REALM_DISCOVERY_ROUTED` audit event. Returning to `/login` after an upstream error clears `DIRECT_SSO` state and re-renders Step 1 to prevent redirect loops. |
| **`ORGANIZATION_CHOOSER`** | Verified, discovery-enabled org domain matches **and** the intersected policy has **≥ 1** enabled SSO provider alongside either additional SSO providers **or** allowed local password/passkey login. | Renders Step 2 (`pages/login_credentials`) with the organization's branding, displaying its allowed SSO buttons and/or local password/passkey inputs. Live organization and connection policy is re-evaluated on render. |
| **`LOCAL_CREDENTIALS`** | Plain username (non-email), unknown domain, unverified or discovery-disabled domain, organization with zero enabled SSO connections, or client disallowed by the organization's application policy. | Renders Step 2 (`pages/login_credentials`) with the standard realm/client login options and the submitted identifier pre-filled. |

- Users can return to Step 1 at any time via `POST /realms/{realm}/login/discover/reset` (clears `PendingHomeRealmLogin`).
- Requests arriving with an explicit `?organization=...` parameter on `/oauth2/authorize` or an explicit organization selected via `/login/organization` bypass HRD Step 1 and render classic organization login directly.

## Anti-Enumeration & Security Guarantees

- **Zero local account enumeration:** Step 1 never queries the `users` table and never reveals whether an email/username exists locally. Unknown emails, unverified domains, discovery-disabled domains, and disallowed client applications all fall back identically to `LOCAL_CREDENTIALS`.
- **No unverified domain hijacking:** Only domains with `status = 'VERIFIED' AND discovery_enabled = TRUE` within the current realm participate in routing.
- **Session-bound state & strict redirect target:** `PendingHomeRealmLogin` is bound in the HTTP session to `(realmId, pendingClientId)` and cleared automatically upon login completion (`LoginCompletionService`). Direct SSO redirects are strictly constrained to internal `/realms/{realm}/broker/{alias}/login` routes (no open redirects).
- **Rate limiting:** `POST /realms/{realm}/login/discover` is protected by `RateLimitingFilter`'s `auth` bucket.
