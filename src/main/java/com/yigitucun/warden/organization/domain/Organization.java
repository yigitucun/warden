package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("organizations")
public record Organization(
		@Id UUID id,
		String publicId,
		UUID realmId,
		String name,
		String displayName,
		String logoUrl,
		String primaryColor,
		String pageBackgroundColor,
		ThirdPartyAccessPolicy thirdPartyAccessPolicy,
		boolean perAppAccessEnabled,
		Instant createdAt,
		Instant updatedAt
) {

	public static final int MAX_NAME_LENGTH = 64;
	public static final int MAX_DISPLAY_NAME_LENGTH = 120;
	public static final int MAX_LOGO_URL_LENGTH = 2048;
	public static final int MAX_METADATA_ENTRIES = 25;
	public static final int MAX_METADATA_KEY_LENGTH = 64;
	public static final int MAX_METADATA_VALUE_LENGTH = 255;

	@PersistenceCreator
	public Organization {
		thirdPartyAccessPolicy = thirdPartyAccessPolicy == null
				? ThirdPartyAccessPolicy.BLOCK
				: thirdPartyAccessPolicy;
	}

	public static Organization create(
			String publicId,
			UUID realmId,
			String name,
			String displayName,
			Instant now
	) {
		return new Organization(
				null,
				publicId,
				realmId,
				name,
				displayName,
				null,
				null,
				null,
				ThirdPartyAccessPolicy.BLOCK,
				false,
				now,
				now
		);
	}

	public Organization withBasicInfo(String name, String displayName, Instant now) {
		return new Organization(
				this.id,
				this.publicId,
				this.realmId,
				name,
				displayName,
				this.logoUrl,
				this.primaryColor,
				this.pageBackgroundColor,
				this.thirdPartyAccessPolicy,
				this.perAppAccessEnabled,
				this.createdAt,
				now
		);
	}

	public Organization withBranding(
			String logoUrl,
			String primaryColor,
			String pageBackgroundColor,
			Instant now
	) {
		return new Organization(
				this.id,
				this.publicId,
				this.realmId,
				this.name,
				this.displayName,
				logoUrl,
				primaryColor,
				pageBackgroundColor,
				this.thirdPartyAccessPolicy,
				this.perAppAccessEnabled,
				this.createdAt,
				now
		);
	}

	public Organization withApplicationPolicy(
			ThirdPartyAccessPolicy thirdPartyAccessPolicy,
			boolean perAppAccessEnabled,
			Instant now
	) {
		return new Organization(
				this.id,
				this.publicId,
				this.realmId,
				this.name,
				this.displayName,
				this.logoUrl,
				this.primaryColor,
				this.pageBackgroundColor,
				thirdPartyAccessPolicy == null ? ThirdPartyAccessPolicy.BLOCK : thirdPartyAccessPolicy,
				perAppAccessEnabled,
				this.createdAt,
				now
		);
	}

	public boolean hasBranding() {
		return (this.logoUrl != null && !this.logoUrl.isBlank())
				|| (this.primaryColor != null && !this.primaryColor.isBlank())
				|| (this.pageBackgroundColor != null && !this.pageBackgroundColor.isBlank());
	}

}
