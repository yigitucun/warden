package com.yigitucun.warden.email.domain;

import java.time.Instant;
import java.util.UUID;

public record RealmSmtpSettings(
		UUID realmId,
		boolean enabled,
		EmailProviderType providerType,
		String providerRegion,
		String providerDomain,
		String apiKeyEncrypted,
		String host,
		int port,
		String username,
		String encryptedPassword,
		String fromAddress,
		String fromName,
		boolean starttlsEnabled,
		boolean sslEnabled,
		Instant updatedAt
) {

	public static final int DEFAULT_PORT = 587;
	public static final int MIN_PORT = 1;
	public static final int MAX_PORT = 65535;

	public RealmSmtpSettings {
		if (providerType == null) {
			providerType = EmailProviderType.SMTP;
		}
	}

	/**
	 * Backward-compatible constructor for callers predating V36 HTTP API providers.
	 */
	public RealmSmtpSettings(
			UUID realmId,
			boolean enabled,
			String host,
			int port,
			String username,
			String encryptedPassword,
			String fromAddress,
			String fromName,
			boolean starttlsEnabled,
			boolean sslEnabled,
			Instant updatedAt
	) {
		this(
				realmId,
				enabled,
				EmailProviderType.SMTP,
				null,
				null,
				null,
				host,
				port,
				username,
				encryptedPassword,
				fromAddress,
				fromName,
				starttlsEnabled,
				sslEnabled,
				updatedAt
		);
	}

	public static RealmSmtpSettings defaults(UUID realmId) {
		return new RealmSmtpSettings(
				realmId,
				false,
				EmailProviderType.SMTP,
				null,
				null,
				null,
				null,
				DEFAULT_PORT,
				null,
				null,
				null,
				null,
				true,
				false,
				null
		);
	}

	public boolean hasPassword() {
		return this.encryptedPassword != null && !this.encryptedPassword.isBlank();
	}

	public boolean hasApiKey() {
		return this.apiKeyEncrypted != null && !this.apiKeyEncrypted.isBlank();
	}

	public String effectiveSmtpHost() {
		if (this.providerType == EmailProviderType.AMAZON_SES) {
			if (this.providerRegion == null || this.providerRegion.isBlank()) {
				return null;
			}
			return "email-smtp." + this.providerRegion.trim() + ".amazonaws.com";
		}
		return this.host;
	}

	@Override
	public String toString() {
		return "RealmSmtpSettings[realmId=" + this.realmId
				+ ", enabled=" + this.enabled
				+ ", providerType=" + this.providerType
				+ ", providerRegion=" + this.providerRegion
				+ ", providerDomain=" + this.providerDomain
				+ ", apiKeyEncrypted=" + (hasApiKey() ? "[REDACTED]" : "null")
				+ ", host=" + this.host
				+ ", port=" + this.port
				+ ", username=" + this.username
				+ ", encryptedPassword=" + (hasPassword() ? "[REDACTED]" : "null")
				+ ", fromAddress=" + this.fromAddress
				+ ", fromName=" + this.fromName
				+ ", starttlsEnabled=" + this.starttlsEnabled
				+ ", sslEnabled=" + this.sslEnabled
				+ ", updatedAt=" + this.updatedAt
				+ "]";
	}

}
