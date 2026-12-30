# Master Key Rotation Runbook

Warden encrypts sensitive persisted secrets at rest with AES-256-GCM and derives domain-separated HMAC-SHA256 subkeys from a keyring managed by `KeyEncryptionService`. This runbook describes how to rotate the master key across single-node and multi-replica deployments with **zero downtime**.

## Keyring Configuration

All keyring settings are configured via environment variables (see [.env.example](../.env.example)):

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `WARDEN_SECURITY_MASTER_KEY` | Yes* | — | Base64-encoded 32-byte (256-bit) active master key used for all new encryptions and active HMAC signing. |
| `WARDEN_SECURITY_MASTER_KEY_FILE` | Yes* | — | Path to a file containing the 32-byte Base64 active master key (*mutually exclusive with `WARDEN_SECURITY_MASTER_KEY`*). |
| `WARDEN_SECURITY_MASTER_KEY_ID` | No | `k1` | Key identifier embedded in `v2:<keyId>:` envelopes. Must match `^[a-zA-Z0-9_-]{1,32}$`. |
| `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS` | No | *(empty)* | Comma-separated `<keyId>:<base64Key>` read-only previous keys used for decryption and HMAC verification. |
| `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS_FILE` | No | *(empty)* | Secret file containing `<keyId>:<base64Key>` entries (comma- or newline-separated; `#` comment lines ignored; *mutually exclusive with `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS`*). |
| `WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP` | No | `false` | When `true`, runs an idempotent startup batch pass (`MasterKeyReencryptionStartupRunner`) re-encrypting long-lived tables to `WARDEN_SECURITY_MASTER_KEY_ID`. |

> **Validation rules:** Startup fails fast if both inline and `*_FILE` variables are set simultaneously, if any key does not decode to exactly 32 bytes, or if any key ID duplicates the active key ID or another previous key ID.

## Ciphertext Envelopes (`v1:` → `v2:<keyId>:`) & AAD Binding

- **Current format (`v2:`):** `v2:<keyId>:<base64(12-byte IV || ciphertext || 16-byte GCM tag)>`.
- **Immutable AAD (`EncryptionContext`):** Every `v2:` encryption binds immutable context as AES-GCM Additional Authenticated Data so ciphertexts cannot be transplanted across realms, columns, or entities:
  - Realm-scoped secrets: `warden:v2|<purpose>|<realmId>`
  - Entity-scoped secrets: `warden:v2|<purpose>|<realmId>|<entityId>`
- **Legacy format (`v1:`):** AAD-less `v1:<base64(...)>` envelopes from `v1.4.x` and earlier remain transparently readable across the entire keyring (active key first, then previous keys in declared order) and are automatically marked for upgrade to `v2:<activeKeyId>:` during re-encryption.

### Encrypted Tables Inventory (7 Tables)

| Table | Encrypted Column(s) | AAD Purpose(s) | Startup Re-Encryption? |
| --- | --- | --- | --- |
| `jwk_keys` | `encrypted_private_jwk` | `jwk.private_key` | Yes |
| `realm_smtp_settings` | `encrypted_password`, `api_key_encrypted` | `smtp.password`, `smtp.api_key` | Yes |
| `user_totp_credentials` | `encrypted_secret` | `mfa.totp_secret` (+ `userId`) | Yes |
| `realm_identity_providers` | `client_secret_encrypted` | `idp.client_secret` (+ `providerId`) | Yes |
| `realm_webhooks` | `secret_encrypted` | `webhook.secret` (+ `webhookId`) | Yes |
| `realm_attack_protection` | `bot_secret_key_encrypted` | `attack_protection.bot_secret` | Yes |
| `oauth2_authorizations` | `state`, `authorization_code_value`, `access_token_value`, `oidc_id_token_value`, `refresh_token_value`, `user_code_value`, `device_code_value` | `oauth2.*` | No (ephemeral; TTL expiry + lazy re-encryption on write) |

## HMAC Subkey Continuity

Services using master-key-derived HMAC-SHA256 subkeys automatically verify against the entire keyring (active key first, then previous keys via `KeyEncryptionService.deriveVerificationSubkeys`) while signing new challenges exclusively with the active key (`deriveActiveSubkey`):

- **ALTCHA Bot Detection (`AltchaService`):** subkey purpose `warden.bot.altcha.hmac.v1`
- **Passwordless Email OTP & Magic Links (`PasswordlessAuthService`):** subkey purpose `warden.passwordless.otp.hmac.v1`

In-flight ALTCHA puzzles and active passwordless login codes remain valid across key rollouts as long as the prior key remains in `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS`.

## Zero-Downtime Rotation Procedure (`k1` → `k2`)

### 1. Generate the New Master Key

```bash
openssl rand -base64 32
```

Store the generated key (`<k2_base64>`) in your secret manager (Kubernetes Secret, Vault, Docker secret, etc.). Never commit keys to version control.

### 2. Stage & Deploy the Keyring

- **Multi-replica rolling deployments (strict zero-error during mixed-pod rollout):**
  1. First deploy all replicas keeping `k1` active and adding `k2` as a read-only entry in `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS=k2:<k2_base64>`. Wait until all pods are ready.
  2. Next promote `k2` to active and move `k1` to previous:
     ```bash
     WARDEN_SECURITY_MASTER_KEY_ID=k2
     WARDEN_SECURITY_MASTER_KEY=<k2_base64>
     WARDEN_SECURITY_PREVIOUS_MASTER_KEYS=k1:<k1_base64>
     ```
     *(Or mount the equivalent `WARDEN_SECURITY_MASTER_KEY_FILE` and `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS_FILE` secret files.)*
- **Single-node deployments:** You can jump directly to step 2b (`MASTER_KEY_ID=k2`, `MASTER_KEY=<k2_base64>`, `PREVIOUS_MASTER_KEYS=k1:<k1_base64>`).

All new writes immediately emit `v2:k2:...` envelopes; existing `v1:` and `v2:k1:...` rows continue to decrypt cleanly.

### 3. Run the Idempotent Re-Encryption Pass

Set `WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP=true` on one node (or across replicas — `MasterKeyReencryptionService` is safe for concurrent multi-node execution) and restart:

- Reads rows in 100-row keyset batches inside short read-only transactions.
- Decrypts and re-encrypts strictly outside database write transactions.
- Applies updates in short write transactions using `FOR UPDATE SKIP LOCKED`, atomic compare-and-swap on the previous ciphertext value, and explicit `AND realm_id = :realmId` tenant scoping so concurrent user/admin updates are never overwritten.
- Publishes `CacheInvalidationService` notifications for affected realms so multi-node Caffeine caches refresh immediately.

Watch for the completion log entry (no secrets or ciphertexts are logged):

```text
Master key re-encryption completed (activeKeyId=k2, scopeRealmId=ALL, scanned=..., reencrypted=..., alreadyCurrent=..., skippedConcurrent=0, ...)
```

If `skippedConcurrent > 0` (live traffic updated a row mid-batch), run one more startup pass or verify via SQL in step 4. Once complete, set `WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP=false`.

### 4. Verify Completion Before Retiring `k1`

1. **Check the 6 long-lived tables** to confirm zero legacy `v1:` or old `v2:k1:` rows remain:

```sql
SELECT 'jwk_keys' AS tbl, COUNT(*) AS old_rows
  FROM jwk_keys WHERE encrypted_private_jwk IS NOT NULL AND encrypted_private_jwk NOT LIKE 'v2:k2:%'
UNION ALL
SELECT 'realm_smtp_settings', COUNT(*)
  FROM realm_smtp_settings
  WHERE (encrypted_password IS NOT NULL AND encrypted_password NOT LIKE 'v2:k2:%')
     OR (api_key_encrypted IS NOT NULL AND api_key_encrypted NOT LIKE 'v2:k2:%')
UNION ALL
SELECT 'user_totp_credentials', COUNT(*)
  FROM user_totp_credentials WHERE encrypted_secret IS NOT NULL AND encrypted_secret NOT LIKE 'v2:k2:%'
UNION ALL
SELECT 'realm_identity_providers', COUNT(*)
  FROM realm_identity_providers WHERE client_secret_encrypted IS NOT NULL AND client_secret_encrypted NOT LIKE 'v2:k2:%'
UNION ALL
SELECT 'realm_webhooks', COUNT(*)
  FROM realm_webhooks WHERE secret_encrypted IS NOT NULL AND secret_encrypted NOT LIKE 'v2:k2:%'
UNION ALL
SELECT 'realm_attack_protection', COUNT(*)
  FROM realm_attack_protection WHERE bot_secret_key_encrypted IS NOT NULL AND bot_secret_key_encrypted NOT LIKE 'v2:k2:%';
```

2. **Account for ephemeral `oauth2_authorizations` and HMAC challenges:**
   - Because `oauth2_authorizations` is not batch-re-encrypted, keep `k1` in `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS` until active refresh tokens/authorizations encrypted under `k1` have rotated or expired (or check `oauth2_authorizations` for remaining `v1:%` / `v2:k1:%` non-expired rows).
   - Keep `k1` at least past your ALTCHA challenge window (35 minutes) and passwordless OTP/Magic Link TTL before retiring it.

### 5. Retire the Old Key (`k1`)

Remove `k1` from `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS` (or empty the variable / secret file), ensure `WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP=false`, and redeploy. Verify startup logs show:

```text
Master keyring initialized (activeKeyId=k2, previousKeys=0)
```
