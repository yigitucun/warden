# SCIM 2.0 Provisioning Guide

Warden implements **SCIM 2.0 (RFC 7643 / RFC 7644)** (`V56`) for automated user and group lifecycle provisioning from enterprise Identity Providers such as **Okta** and **Microsoft Entra ID**, as well as custom SCIM 2.0 clients.

## Architecture & Protocol Overview

- **SCIM 2.0 Base URL:** `<WARDEN_PUBLIC_URL>/realms/{realm}/scim/v2`
- **Media Type:** Responses use `application/scim+json;charset=UTF-8`. Write endpoints (`POST`, `PUT`, `PATCH`) accept both `application/scim+json` and `application/json`.
- **Stateless Bearer Authentication (`ScimSecurityConfiguration`):** Every request under `/realms/{realm}/scim/v2/**` (including Discovery endpoints) requires a valid `Authorization: Bearer wscim_<token>` header bound to `{realm}`.
- **Token Security (`scim_tokens`):** Tokens are generated with 256 bits of cryptographic entropy (`wscim_` prefix), returned **once** upon creation, stored in PostgreSQL strictly as a 64-character lowercase SHA-256 hex digest (`token_hash`), and verified in constant time. `last_used_at` updates are throttled to once per 60 seconds to avoid write amplification.
- **External IDs:** Both `users` and `groups` carry a realm-scoped `scim_external_id` column backed by partial unique indexes (`ux_users_realm_scim_external_id`, `ux_groups_realm_scim_external_id`).

## Token Scopes & Multi-Org Isolation

SCIM bearer tokens can be created at two scopes:

| Scope | Visibility & Write Boundary | Delete Semantics |
| --- | --- | --- |
| **Realm-wide** (`organizationId = null`) | Full visibility and lifecycle management over all users and groups in the realm. | `DELETE /Users/{id}` triggers the deprovisioning kill-switch, removes credentials, and hard-deletes the user. `DELETE /Groups/{id}` deletes the group. |
| **Organization-scoped** (`organizationId = <uuid>`) | Strictly isolated to members and linked groups of that single organization. `POST /Users` automatically adds the user to the organization (`ORGANIZATION_MEMBER_ADDED`); `POST /Groups` automatically links the group (`ORGANIZATION_GROUP_LINKED`). | **Multi-org safe:** `DELETE /Users/{id}` always runs the deprovisioning kill-switch and unlinks the user from the organization — if the user belongs to other organizations in the realm, the account is preserved (`multiOrgPreserved=true`); otherwise credentials and account are hard-deleted. `DELETE /Groups/{id}` unlinks the group and preserves it when linked to other organizations. |

### Zero Cross-Organization Enumeration

When authenticating with an organization-scoped token:

- `GET /Users` and `GET /Groups` return only resources belonging to the token's organization.
- Direct `GET`, `PUT`, `PATCH`, or `DELETE` against an out-of-organization user or group ID returns `404 Not Found`.
- Adding a member to a group (`POST`/`PUT`/`PATCH /Groups`) validates that every member UUID exists in the realm **and** belongs to the scoped organization; missing and out-of-organization IDs both return an identical `400 invalidValue` error.

## Immediate Deprovisioning Kill-Switch

Deactivating a user (`active: false` via `PATCH` or `PUT /Users/{id}`) or deleting a user (`DELETE /Users/{id}`) executes Warden's deprovisioning kill-switch synchronously within the same transaction (and **before** any username update so OAuth2 authorizations keyed by username are revoked deterministically):

1. **Account Disabled / Deleted:** Sets `users.enabled = false` (on deactivation) or deletes credentials and user record (on `DELETE`, subject to multi-org preservation rules).
2. **Sessions & OAuth2 Tokens Revoked:** Revokes all active HTTP sessions (`user_sessions` and `spring_session`) and all OAuth2 authorizations / refresh tokens (`UserSessionService.revokeAllUserSessions`).
3. **Trusted MFA Devices Revoked:** Immediately revokes all trusted MFA devices (`user_trusted_devices`).
4. **OIDC Back-Channel Logout Enqueued:** Enqueues `logout+jwt` deliveries (`oidc_backchannel_logout_deliveries`) to all participating relying parties. `V56` sets `fk_oidc_bcl_deliveries_user` to `ON DELETE SET NULL (user_id)` so pending Back-Channel Logout notifications still deliver even after a hard `DELETE /Users/{id}`.
5. **Audit & Outbound Webhooks:** Records `USER_DISABLED`, `USER_SESSIONS_REVOKED`, `USER_DELETED`, and/or `ORGANIZATION_MEMBER_REMOVED` audit events (with `source=scim, tokenId=<uuid>`) and dispatches subscribed realm webhooks.

Re-activating a user (`active: true`) re-enables the account and records `USER_ENABLED`.

## Identity Provider Setup Guides

### Creating a SCIM Bearer Token

1. In the **Admin Console**, select your target realm and open **Directory → SCIM Provisioning** (`/admin/realms/{realm}/scim`) — or click **SCIM Tokens** from an **Organization** detail page to pre-select that organization.
2. Copy the **SCIM 2.0 Base URL** (`https://auth.example.com/realms/{realm}/scim/v2`).
3. Click **Create Token**, enter a descriptive name (e.g. `Okta Production` or `Entra ID`), choose **Realm-wide** or a specific **Organization**, pick an expiration policy, and copy the one-time `wscim_...` bearer token immediately.

> Delegated admins with `REALM_ADMIN` on their assigned realm can manage SCIM tokens; `REALM_VIEWER` accounts are denied access and do not see SCIM Provisioning in navigation.

---

### Okta Setup

1. In the **Okta Admin Console**, open your Warden OIDC app (or create a **SCIM 2.0 Test App (Header Auth)** integration).
2. Enable **SCIM provisioning** on the **General** tab, then open **Provisioning → Integration → Edit**:
   - **SCIM connector base URL:** `https://auth.example.com/realms/<realm>/scim/v2`
   - **Unique identifier field for users:** `userName`
   - **Supported provisioning actions:** Enable **Push New Users**, **Push Profile Updates**, **Push Groups** (and optionally **Import New Users** / **Import Groups**).
   - **Authentication Mode:** `HTTP Header`
   - **Authorization:** Paste the bearer token value (`wscim_...`; Okta prefixes `Bearer` automatically on standard SCIM 2.0 Header Auth templates — if using a custom raw header field, enter `Bearer wscim_...`).
3. Click **Test Connector Configuration** and save.
4. Under **Provisioning → To App → Edit**, enable:
   - **Create Users**
   - **Update User Attributes**
   - **Deactivate Users** (triggers Warden's immediate deprovisioning kill-switch via `PATCH {"active": false}`)
5. Use **Push Groups** to create and synchronize Okta groups with Warden `/Groups`.

---

### Microsoft Entra ID Setup

1. In the **Microsoft Entra admin center**, navigate to **Identity → Applications → Enterprise applications** and open (or create a non-gallery) application for Warden.
2. Open **Provisioning → Get started** and set **Provisioning Mode** to **Automatic**.
3. Expand **Admin Credentials**:
   - **Tenant URL:** `https://auth.example.com/realms/<realm>/scim/v2`
   - **Secret Token:** Paste the raw `wscim_...` bearer token.
4. Click **Test Connection** to verify connectivity, then **Save**.
5. Under **Mappings**, verify **Provision Microsoft Entra ID Users** and **Provision Microsoft Entra ID Groups**:
   - Mapped user attributes: `userName`, `externalId`, `active`, `name.givenName`, `name.familyName`, `name.formatted` / `displayName`, and `emails[type eq "work"].value`.
   - Mapped group attributes: `displayName`, `externalId`, and `members`.
6. Assign target users and groups under **Users and groups**, then set **Provisioning Status** to **On**.

---

### Tested Okta & Microsoft Entra ID Dialect Compatibility

Warden's `ScimPatchParser` and `ScimGroupPatchParser` handle real-world IdP quirks out of the box:

- **Case-insensitive `op`:** Accepts `add`/`replace`/`remove` as well as Entra ID's `Add`/`Replace`/`Remove`.
- **Entra ID string booleans:** Parses both JSON booleans (`true`/`false`) and string booleans (`"True"`/`"False"`) for `active` and `emails[].primary`.
- **Path-less and dotted-key `PATCH`:** Supports both explicit `path` operations and path-less object patches (including dotted keys like `{"name.givenName": "Ada", "name.familyName": "Lovelace"}`).
- **Email value-path `PATCH`:** Supports `emails[type eq "work"].value`, `emails[primary eq true].value`, and `emails` arrays.
- **Group membership removal dialects:** Supports Okta value-filter paths (`members[value eq "<userId>"]`, single or double quotes, `or` lists, `and type eq "User"`), Entra ID value-array bodies (`{"op": "Remove", "path": "members", "value": [{"value": "<userId>"}]}`), and clear-all (`{"op": "Remove", "path": "members"}`).
- **`excludedAttributes` optimization:** `GET /Groups?excludedAttributes=members` (sent by Entra ID during group sync) and `GET /Users?excludedAttributes=groups` omit membership fields and skip membership SQL joins completely.
- **Graceful optional attribute handling:** Unmapped optional core/enterprise attributes (such as `title`, `phoneNumbers`, `addresses`, and `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:*`) are ignored instead of rejecting the sync payload.

## Supported Endpoints, Filters & Pagination

### SCIM 2.0 Endpoints (`/realms/{realm}/scim/v2`)

| Method & Path | Description |
| --- | --- |
| `GET /ServiceProviderConfig` | RFC 7643 provider capabilities (`patch`, `filter`, `maxResults: 200`, `oauthbearertoken`). |
| `GET /ResourceTypes` & `GET /ResourceTypes/{id}` | Lists `User` and `Group` resource type definitions. |
| `GET /Schemas` & `GET /Schemas/{id}` | Lists core `User` and `Group` SCIM 2.0 schemas. |
| `GET /Users` | List / filter users (`filter`, `startIndex`, `count`, `excludedAttributes=groups`). |
| `POST /Users` | Create a user (`201 Created`; auto-adds org membership for org-scoped tokens). |
| `GET /Users/{id}` | Fetch a single user (`excludedAttributes=groups` supported). |
| `PUT /Users/{id}` | Full replace of user profile and `active` state. |
| `PATCH /Users/{id}` | RFC 7644 `PatchOp` partial updates & immediate deactivation kill-switch. |
| `DELETE /Users/{id}` | Immediate kill-switch + delete (or multi-org safe unlink). |
| `GET /Groups` | List / filter groups (`filter`, `startIndex`, `count`, `excludedAttributes=members`). |
| `POST /Groups` | Create a group with optional initial members (`201 Created`; auto-links org for org-scoped tokens). |
| `GET /Groups/{id}` | Fetch a single group (`excludedAttributes=members` supported). |
| `PUT /Groups/{id}` | Replace group `displayName`, `externalId`, and exact `members` diff. |
| `PATCH /Groups/{id}` | RFC 7644 `PatchOp` rename and membership `add` / `remove` / `replace`. |
| `DELETE /Groups/{id}` | Delete group (or multi-org safe unlink). |

### Pagination & Filter Grammar

- **Pagination:** 1-based `startIndex` (default `1`) and `count` (default `50`, max `200`).
- **Operators:** `eq`, `co`, `sw`, `pr`, plus logical `and`, `or`, `not (...)`, and grouping parentheses `(...)`.
- **Allowed `/Users` filter attributes:** `userName`, `externalId`, `emails.value` (plus `emails[type eq "work"].value` / `emails[primary eq true].value`), `active` (`eq` with `true`/`false`), `name.givenName`, `name.familyName`, `displayName`, `id`.
- **Allowed `/Groups` filter attributes:** `displayName`, `externalId`, `id`, `members.value` (plus `members[value eq "<userId>"]` / `members[type eq "User"].value`).
- All filter expressions are parsed by a pure-Java allowlisted recursive-descent AST (`ScimFilterParser`, max 2,048 chars / 128 tokens / 16 nesting levels) with parameterized SQL bindings only.

## Admin REST API Examples

SCIM bearer tokens can also be managed programmatically via Warden's JWT-authenticated Admin REST API (`/api/v1/realms/{realm}/scim/tokens`) using M2M tokens with `warden:admin:read` (for `GET`) and `warden:admin:write` (for `POST` / `DELETE`).

### Create a Realm-Wide Token (90-Day Expiration)

```bash
curl -X POST "https://auth.example.com/api/v1/realms/acme/scim/tokens" \
  -H "Authorization: Bearer ${ADMIN_ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Okta Production",
    "expiresInDays": 90
  }'
```

### Create an Organization-Scoped Token (Explicit `expiresAt`)

```bash
curl -X POST "https://auth.example.com/api/v1/realms/acme/scim/tokens" \
  -H "Authorization: Bearer ${ADMIN_ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Entra ID - Northwind",
    "organizationId": "11111111-2222-3333-4444-555555555555",
    "expiresAt": "2027-12-31T23:59:59Z"
  }'
```

The `201 Created` response returns the token metadata together with the one-time `token` (`wscim_...`) field. Subsequent `GET` requests never return `token` or `tokenHash`.

### List Tokens (Optional Organization Filter)

```bash
# All tokens in the realm
curl "https://auth.example.com/api/v1/realms/acme/scim/tokens" \
  -H "Authorization: Bearer ${ADMIN_ACCESS_TOKEN}"

# Filtered to a single organization
curl "https://auth.example.com/api/v1/realms/acme/scim/tokens?organizationId=11111111-2222-3333-4444-555555555555" \
  -H "Authorization: Bearer ${ADMIN_ACCESS_TOKEN}"
```

### Revoke a Token (Idempotent)

```bash
curl -X DELETE "https://auth.example.com/api/v1/realms/acme/scim/tokens/${TOKEN_ID}" \
  -H "Authorization: Bearer ${ADMIN_ACCESS_TOKEN}"
```

Returns `204 No Content`. The revoked bearer token is rejected immediately with `401 Unauthorized` on `/realms/{realm}/scim/v2/**`.

### Permanently Delete a Revoked or Expired Token

```bash
curl -X DELETE "https://auth.example.com/api/v1/realms/acme/scim/tokens/${TOKEN_ID}?permanent=true" \
  -H "Authorization: Bearer ${ADMIN_ACCESS_TOKEN}"
```

Returns `204 No Content`, removes the row from `scim_tokens`, and records a `SCIM_TOKEN_DELETED` audit event. As a two-step safety guard, calling `?permanent=true` on a still-`ACTIVE` token returns `409 Conflict` — revoke the token first before permanently deleting it.
