package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

import com.yigitucun.warden.client.domain.ClientConnectionType;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("organization_connections")
public record OrganizationConnection(
		@Id UUID id,
		UUID realmId,
		UUID organizationId,
		ClientConnectionType connectionType,
		UUID idpId,
		boolean enabled,
		Instant createdAt,
		Instant updatedAt
) {

	public static final String KEY_PASSWORD = "PASSWORD";
	public static final String KEY_PASSKEY = "PASSKEY";
	public static final String KEY_IDP_PREFIX = "IDP:";

	@PersistenceCreator
	public OrganizationConnection {
	}

	public static OrganizationConnection forPassword(UUID realmId, UUID organizationId, boolean enabled, Instant now) {
		return new OrganizationConnection(null, realmId, organizationId, ClientConnectionType.PASSWORD, null, enabled, now, now);
	}

	public static OrganizationConnection forPasskey(UUID realmId, UUID organizationId, boolean enabled, Instant now) {
		return new OrganizationConnection(null, realmId, organizationId, ClientConnectionType.PASSKEY, null, enabled, now, now);
	}

	public static OrganizationConnection forIdp(UUID realmId, UUID organizationId, UUID idpId, boolean enabled, Instant now) {
		return new OrganizationConnection(null, realmId, organizationId, ClientConnectionType.IDP, idpId, enabled, now, now);
	}

	public OrganizationConnection withEnabled(boolean enabled, Instant now) {
		return new OrganizationConnection(
				this.id,
				this.realmId,
				this.organizationId,
				this.connectionType,
				this.idpId,
				enabled,
				this.createdAt,
				now
		);
	}

	public String connectionKey() {
		if (this.connectionType == ClientConnectionType.IDP && this.idpId != null) {
			return KEY_IDP_PREFIX + this.idpId;
		}
		return this.connectionType != null ? this.connectionType.name() : "";
	}

	public static String keyForIdp(UUID idpId) {
		return KEY_IDP_PREFIX + idpId;
	}

}
