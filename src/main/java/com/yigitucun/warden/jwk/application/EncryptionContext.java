package com.yigitucun.warden.jwk.application;

import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.regex.Pattern;

import org.jspecify.annotations.Nullable;

/**
 * Immutable context bound as AES-GCM Additional Authenticated Data (AAD) in {@code v2:} envelopes.
 *
 * <p>Only immutable identifiers ({@code realmId}, constant {@code purpose}, and optional immutable
 * {@code entityId}) may be included here; mutable attributes (email, alias, name, client_id) must
 * never be bound into AAD.
 *
 * <p>Canonical AAD format:
 * <ul>
 *   <li>Without entityId: {@code warden:v2|<purpose>|<realmId>}</li>
 *   <li>With entityId: {@code warden:v2|<purpose>|<realmId>|<entityId>}</li>
 * </ul>
 */
public record EncryptionContext(UUID realmId, String purpose, @Nullable UUID entityId) {

	public static final String PURPOSE_JWK_PRIVATE_KEY = "jwk.private_key";
	public static final String PURPOSE_SMTP_PASSWORD = "smtp.password";
	public static final String PURPOSE_SMTP_API_KEY = "smtp.api_key";
	public static final String PURPOSE_TOTP_SECRET = "mfa.totp_secret";
	public static final String PURPOSE_IDP_CLIENT_SECRET = "idp.client_secret";
	public static final String PURPOSE_WEBHOOK_SECRET = "webhook.secret";
	public static final String PURPOSE_ATTACK_PROTECTION_BOT_SECRET = "attack_protection.bot_secret";
	public static final String PURPOSE_OAUTH2_STATE = "oauth2.state";
	public static final String PURPOSE_OAUTH2_AUTHORIZATION_CODE = "oauth2.authorization_code";
	public static final String PURPOSE_OAUTH2_ACCESS_TOKEN = "oauth2.access_token";
	public static final String PURPOSE_OAUTH2_OIDC_ID_TOKEN = "oauth2.oidc_id_token";
	public static final String PURPOSE_OAUTH2_REFRESH_TOKEN = "oauth2.refresh_token";
	public static final String PURPOSE_OAUTH2_USER_CODE = "oauth2.user_code";
	public static final String PURPOSE_OAUTH2_DEVICE_CODE = "oauth2.device_code";

	private static final String AAD_PREFIX = "warden:v2|";
	private static final Pattern PURPOSE_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{1,64}$");

	public EncryptionContext {
		if (realmId == null) {
			throw new IllegalArgumentException("Encryption context realmId must not be null");
		}
		if (purpose == null || purpose.isBlank()) {
			throw new IllegalArgumentException("Encryption context purpose must not be blank");
		}
		if (purpose.indexOf('|') >= 0 || purpose.indexOf(':') >= 0 || !PURPOSE_PATTERN.matcher(purpose).matches()) {
			throw new IllegalArgumentException(
					"Encryption context purpose must match [a-zA-Z0-9._-]{1,64} and must not contain '|' or ':'");
		}
	}

	public static EncryptionContext of(UUID realmId, String purpose) {
		return new EncryptionContext(realmId, purpose, null);
	}

	public static EncryptionContext of(UUID realmId, String purpose, UUID entityId) {
		if (entityId == null) {
			throw new IllegalArgumentException("Encryption context entityId must not be null");
		}
		return new EncryptionContext(realmId, purpose, entityId);
	}

	public static EncryptionContext jwkPrivateKey(UUID realmId) {
		return of(realmId, PURPOSE_JWK_PRIVATE_KEY);
	}

	public static EncryptionContext smtpPassword(UUID realmId) {
		return of(realmId, PURPOSE_SMTP_PASSWORD);
	}

	public static EncryptionContext smtpApiKey(UUID realmId) {
		return of(realmId, PURPOSE_SMTP_API_KEY);
	}

	public static EncryptionContext totpSecret(UUID realmId, UUID userId) {
		return of(realmId, PURPOSE_TOTP_SECRET, userId);
	}

	public static EncryptionContext idpClientSecret(UUID realmId, UUID providerId) {
		return of(realmId, PURPOSE_IDP_CLIENT_SECRET, providerId);
	}

	public static EncryptionContext webhookSecret(UUID realmId, UUID webhookId) {
		return of(realmId, PURPOSE_WEBHOOK_SECRET, webhookId);
	}

	public static EncryptionContext attackProtectionBotSecret(UUID realmId) {
		return of(realmId, PURPOSE_ATTACK_PROTECTION_BOT_SECRET);
	}

	public static EncryptionContext oauth2State(UUID realmId) {
		return of(realmId, PURPOSE_OAUTH2_STATE);
	}

	public static EncryptionContext oauth2AuthorizationCode(UUID realmId) {
		return of(realmId, PURPOSE_OAUTH2_AUTHORIZATION_CODE);
	}

	public static EncryptionContext oauth2AccessToken(UUID realmId) {
		return of(realmId, PURPOSE_OAUTH2_ACCESS_TOKEN);
	}

	public static EncryptionContext oauth2OidcIdToken(UUID realmId) {
		return of(realmId, PURPOSE_OAUTH2_OIDC_ID_TOKEN);
	}

	public static EncryptionContext oauth2RefreshToken(UUID realmId) {
		return of(realmId, PURPOSE_OAUTH2_REFRESH_TOKEN);
	}

	public static EncryptionContext oauth2UserCode(UUID realmId) {
		return of(realmId, PURPOSE_OAUTH2_USER_CODE);
	}

	public static EncryptionContext oauth2DeviceCode(UUID realmId) {
		return of(realmId, PURPOSE_OAUTH2_DEVICE_CODE);
	}

	public String canonicalAad() {
		if (this.entityId == null) {
			return AAD_PREFIX + this.purpose + "|" + this.realmId;
		}
		return AAD_PREFIX + this.purpose + "|" + this.realmId + "|" + this.entityId;
	}

	public byte[] aadBytes() {
		return canonicalAad().getBytes(StandardCharsets.UTF_8);
	}

}
