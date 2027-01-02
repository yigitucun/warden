# Admin REST API Quickstart

Automate Warden administration using the stateless, versioned M2M Admin REST API (`/api/v1/**`).

## 1. Security Model

- **Grant type**: `client_credentials` only. User access tokens are rejected.
- **Required JWT claims** (validated locally against the realm's JWK set with no outbound network calls):
  - `iss`: trusted realm issuer (`http://localhost:8080/realms/<realm>`)
  - `aud`: must be **exactly** `["warden:admin-api"]` (single audience value)
  - `grant_type`: `"client_credentials"`
  - `client_id`: must equal `sub`, and the client must be enabled with `client_credentials` enabled
- **Scopes**:
  - `warden:admin:read` — `GET` and `HEAD`
  - `warden:admin:write` — `POST`, `PUT`, `PATCH`, and `DELETE`
  - > **`warden:admin:write` does NOT imply `warden:admin:read`.** Request both scopes if your client reads and mutates resources.
- **Realm isolation**:
  - A token issued by the **`master`** realm can manage global endpoints (`GET/HEAD/POST /api/v1/realms`, `DELETE /api/v1/realms/{realm}`, `/api/v1/realms/{realm}/delegated-admins/**`) and any target realm (`/api/v1/realms/{realm}/**`).
  - A token issued by a **target realm** `<realm>` is strictly confined to `/api/v1/realms/{realm}/**` for that realm.
- **Errors**: Returned as RFC 7807 / RFC 9457 `ProblemDetail` (`application/problem+json`). `401 Unauthorized` includes `WWW-Authenticate: Bearer realm="warden"`.

### Create an M2M Client in Warden

In the Warden Admin Console (under `master` for cross-realm/global automation, or under `<realm>` for single-realm automation):

- **Application Type**: `M2M` (`M2M`)
- **Grant Type**: `client_credentials`
- **Authentication Method**: `client_secret_basic` (or `client_secret_post`)
- **Scopes**: `warden:admin:read`, `warden:admin:write`

---

## 2. Step-by-Step `curl` Walkthrough

Set shell variables first:

```bash
export WARDEN_URL="http://localhost:8080"
export TOKEN_REALM="master"        # or "acme" for a single-realm M2M client
export TARGET_REALM="acme"
export CLIENT_ID="your-m2m-client-id"
export CLIENT_SECRET="your-m2m-client-secret"
```

### Step 1: Obtain a Bearer JWT

```bash
export TOKEN=$(curl -sS -X POST "${WARDEN_URL}/realms/${TOKEN_REALM}/oauth2/token" \
  -u "${CLIENT_ID}:${CLIENT_SECRET}" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials" \
  -d "scope=warden:admin:read warden:admin:write" \
  | jq -r '.access_token')
```

### Step 2: List and Create Users

List users (`GET /api/v1/realms/{realm}/users?q=&page=0&size=25`):

```bash
curl -sS "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/users?page=0&size=25" \
  -H "Authorization: Bearer ${TOKEN}" | jq
```

Response (`UserPageResponse`):

```json
{
  "items": [
    {
      "id": "b6d9f1b2-3e4f-4a5b-8c9d-0e1f2a3b4c5d",
      "username": "alice",
      "email": "alice@example.com",
      "firstName": "Alice",
      "lastName": "Smith",
      "enabled": true,
      "emailVerified": true,
      "locked": false,
      "createdAt": "2027-01-01T10:00:00Z",
      "updatedAt": "2027-01-01T10:00:00Z"
    }
  ],
  "page": 0,
  "pageSize": 25,
  "totalItems": 1,
  "totalPages": 1
}
```

Create a user (`POST /api/v1/realms/{realm}/users`, returns `201 Created`):

```bash
curl -sS -X POST "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/users" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "bob",
    "email": "bob@example.com",
    "firstName": "Bob",
    "lastName": "Jones",
    "password": "ChangeMe123!",
    "enabled": true,
    "emailVerified": false,
    "publicMetadata": { "plan": "pro" }
  }' | jq
```

The `UserResponse` body includes `id`, `username`, `email`, `firstName`, `lastName`, `enabled`, `emailVerified`, `locked`, `lockedUntil`, `hasPassword`, `mfaEnabled`, `roles`, `groups`, `effectiveRoles`, `effectivePermissions`, `publicMetadata`, `privateMetadata`, `createdAt`, and `updatedAt`.

### Step 3: List & Create Organizations and SCIM Tokens

List organizations (`GET /api/v1/realms/{realm}/organizations?q=&page=0&size=25`):

```bash
curl -sS "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/organizations?page=0&size=25" \
  -H "Authorization: Bearer ${TOKEN}" | jq
```

Create an organization (`POST /api/v1/realms/{realm}/organizations`, returns `201 Created`):

```bash
export ORG_ID=$(curl -sS -X POST "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/organizations" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "acme-corp",
    "displayName": "Acme Corp"
  }' | jq -r '.id')
```

The `OrganizationResponse` body returns `id` (UUID), `publicId`, `name`, `displayName`, `logoUrl`, `primaryColor`, `pageBackgroundColor`, `thirdPartyAccessPolicy`, `perAppAccessEnabled`, `createdAt`, and `updatedAt`.

List SCIM bearer tokens (optionally filtered by `organizationId`):

```bash
curl -sS "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/scim/tokens?organizationId=${ORG_ID}" \
  -H "Authorization: Bearer ${TOKEN}" | jq
```

Create an organization-scoped SCIM bearer token (`POST /api/v1/realms/{realm}/scim/tokens`, returns `201 Created`):

```bash
curl -sS -X POST "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/scim/tokens" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"okta-sync\",
    \"organizationId\": \"${ORG_ID}\",
    \"expiresInDays\": 90
  }" | jq
```

- Pass either `expiresInDays` (`1`–`3650`) **or** an ISO-8601 `expiresAt` timestamp, never both. Omit `organizationId` for a realm-wide token.
- The response (`ScimTokenCreatedResponse`) returns the raw `wscim_...` value in `token` **only once**, along with `id`, `name`, `organizationId`, `organizationName`, `tokenPrefix`, `status`, `enabled`, `expiresAt`, `lastUsedAt`, `createdBy`, `createdAt`, and `revokedAt`.
- To revoke a token: `DELETE /api/v1/realms/{realm}/scim/tokens/{tokenId}`. Add `?permanent=true` to permanently delete an already `REVOKED` or `EXPIRED` token (returns `409 Conflict` if still `ACTIVE`).

### Step 4: Filter Webhook Deliveries

Query recent deliveries (`GET /api/v1/realms/{realm}/webhooks/deliveries`):

| Query Param | Required | Allowed Values / Notes |
| --- | --- | --- |
| `webhookId` | No | UUID of a specific webhook in the realm |
| `status` | No | `PENDING`, `SUCCEEDED`, `FAILED`, or `DEAD` (case-insensitive) |
| `limit` | No | Defaults to `50` when omitted or `<= 0`; maximum `200` |

```bash
curl -sS "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/webhooks/deliveries?webhookId=<webhook-uuid>&status=FAILED&limit=50" \
  -H "Authorization: Bearer ${TOKEN}" | jq
```

Response items (`WebhookDeliveryResponse`):

```json
[
  {
    "id": "11111111-2222-3333-4444-555555555555",
    "webhookId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "eventId": "99999999-8888-7777-6666-555555555555",
    "eventType": "user.created",
    "status": "FAILED",
    "attemptCount": 2,
    "nextAttemptAt": "2027-01-02T12:35:00Z",
    "lastHttpStatus": 502,
    "lastError": "Bad Gateway",
    "createdAt": "2027-01-02T12:30:00Z",
    "retryable": true
  }
]
```

To requeue a `FAILED` or `DEAD` delivery (`202 Accepted`):

```bash
curl -sS -X POST "${WARDEN_URL}/api/v1/realms/${TARGET_REALM}/webhooks/deliveries/<delivery-uuid>/retry" \
  -H "Authorization: Bearer ${TOKEN}"
```

---

## 3. OpenAPI 3 Schema & Swagger UI (Optional)

Both OpenAPI JSON docs and Swagger UI are **disabled by default** and scoped exclusively to `/api/v1/**`:

```dotenv
WARDEN_OPENAPI_ENABLED=true
WARDEN_SWAGGER_UI_ENABLED=true
```

When enabled:

- OpenAPI 3 JSON: `http://localhost:8080/v3/api-docs`
- Swagger UI: `http://localhost:8080/swagger-ui/index.html`

> **Production warning:** `/v3/api-docs` and `/swagger-ui/**` are served without authentication (`permitAll()`), and Swagger UI applies a relaxed CSP allowing `'unsafe-inline'` scripts and styles. Keep them disabled in public production deployments, or restrict access strictly to an internal network / reverse proxy.
