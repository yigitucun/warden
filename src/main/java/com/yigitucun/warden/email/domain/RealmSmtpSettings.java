package com.yigitucun.warden.email.domain;

import java.time.Instant;
import java.util.UUID;

public record RealmSmtpSettings(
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

	public static final int DEFAULT_PORT = 587;
	public static final int MIN_PORT = 1;
	public static final int MAX_PORT = 65535;

	public static RealmSmtpSettings defaults(UUID realmId) {
		return new RealmSmtpSettings(
				realmId,
				false,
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

	@Override
	public String toString() {
		return "RealmSmtpSettings[realmId=" + this.realmId
				+ ", enabled=" + this.enabled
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
