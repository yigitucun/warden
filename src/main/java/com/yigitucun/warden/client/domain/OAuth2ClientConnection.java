package com.yigitucun.warden.client.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("oauth2_client_connections")
public record OAuth2ClientConnection(
		@Id UUID id,
		UUID realmId,
		UUID registeredClientId,
		ClientConnectionType connectionType,
		UUID idpId,
		boolean enabled,
		Instant updatedAt
) {

	@PersistenceCreator
	public OAuth2ClientConnection {
		if (connectionType == ClientConnectionType.IDP && idpId == null) {
			throw new IllegalArgumentException("idpId must not be null for IDP connection type");
		}
		if (connectionType != ClientConnectionType.IDP && idpId != null) {
			throw new IllegalArgumentException("idpId must be null for non-IDP connection type: " + connectionType);
		}
	}

	public static OAuth2ClientConnection forPassword(
			UUID realmId,
			UUID registeredClientId,
			boolean enabled,
			Instant now
	) {
		return new OAuth2ClientConnection(
				null,
				realmId,
				registeredClientId,
				ClientConnectionType.PASSWORD,
				null,
				enabled,
				now
		);
	}

	public static OAuth2ClientConnection forPasskey(
			UUID realmId,
			UUID registeredClientId,
			boolean enabled,
			Instant now
	) {
		return new OAuth2ClientConnection(
				null,
				realmId,
				registeredClientId,
				ClientConnectionType.PASSKEY,
				null,
				enabled,
				now
		);
	}

	public static OAuth2ClientConnection forIdp(
			UUID realmId,
			UUID registeredClientId,
			UUID idpId,
			boolean enabled,
			Instant now
	) {
		return new OAuth2ClientConnection(
				null,
				realmId,
				registeredClientId,
				ClientConnectionType.IDP,
				idpId,
				enabled,
				now
		);
	}

	public OAuth2ClientConnection withEnabled(boolean nextEnabled, Instant now) {
		return new OAuth2ClientConnection(
				this.id,
				this.realmId,
				this.registeredClientId,
				this.connectionType,
				this.idpId,
				nextEnabled,
				now
		);
	}

}
