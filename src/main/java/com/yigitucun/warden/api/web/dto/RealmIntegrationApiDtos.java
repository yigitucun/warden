package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.realmconfig.application.RealmImportSummary;

public final class RealmIntegrationApiDtos {

	private RealmIntegrationApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record IdentityProviderResponse(
			UUID id,
			String alias,
			String preset,
			String protocol,
			String displayName,
			boolean enabled,
			String clientId,
			boolean clientSecretConfigured,
			String issuerUri,
			String authorizationUri,
			String tokenUri,
			String userInfoUri,
			String jwkSetUri,
			String scopes,
			String userIdAttribute,
			String emailAttribute,
			String nameAttribute,
			boolean autoCreateUsers,
			Instant createdAt,
			Instant updatedAt
	) {

		public static IdentityProviderResponse from(IdentityProvider idp) {
			return new IdentityProviderResponse(
					idp.id(),
					idp.alias(),
					idp.presetKey(),
					idp.protocol() != null ? idp.protocol().name() : null,
					idp.displayName(),
					idp.enabled(),
					idp.clientId(),
					idp.hasClientSecret(),
					idp.issuerUri(),
					idp.authorizationUri(),
					idp.tokenUri(),
					idp.userInfoUri(),
					idp.jwkSetUri(),
					idp.scopes(),
					idp.userIdAttribute(),
					idp.emailAttribute(),
					idp.nameAttribute(),
					idp.autoCreateUsers(),
					idp.createdAt(),
					idp.updatedAt()
			);
		}

	}

	public record CreateIdentityProviderRequest(
			String preset,
			String alias,
			String displayName,
			Boolean enabled,
			String clientId,
			String clientSecret,
			String issuerUri,
			String authorizationUri,
			String tokenUri,
			String userInfoUri,
			String jwkSetUri,
			String scopes,
			String userIdAttribute,
			String emailAttribute,
			String nameAttribute,
			Boolean autoCreateUsers
	) {
	}

	public record PatchIdentityProviderRequest(
			String displayName,
			Boolean enabled,
			String clientId,
			String clientSecret,
			String issuerUri,
			String authorizationUri,
			String tokenUri,
			String userInfoUri,
			String jwkSetUri,
			String scopes,
			String userIdAttribute,
			String emailAttribute,
			String nameAttribute,
			Boolean autoCreateUsers
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SmtpSettingsResponse(
			boolean enabled,
			String providerType,
			String providerRegion,
			String providerDomain,
			boolean apiKeyConfigured,
			String host,
			int port,
			String username,
			boolean passwordConfigured,
			String fromAddress,
			String fromName,
			boolean starttlsEnabled,
			boolean sslEnabled,
			Instant updatedAt
	) {

		public static SmtpSettingsResponse from(RealmSmtpSettings settings) {
			return new SmtpSettingsResponse(
					settings.enabled(),
					settings.providerType().name(),
					settings.providerRegion(),
					settings.providerDomain(),
					settings.hasApiKey(),
					settings.host(),
					settings.port(),
					settings.username(),
					settings.hasPassword(),
					settings.fromAddress(),
					settings.fromName(),
					settings.starttlsEnabled(),
					settings.sslEnabled(),
					settings.updatedAt()
			);
		}

	}

	public record PutSmtpSettingsRequest(
			Boolean enabled,
			String providerType,
			String providerRegion,
			String providerDomain,
			String apiKey,
			Boolean clearApiKey,
			String host,
			Integer port,
			String username,
			String password,
			Boolean clearPassword,
			String fromAddress,
			String fromName,
			Boolean starttlsEnabled,
			Boolean sslEnabled
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record AuditLogResponse(
			UUID id,
			UUID actorUserId,
			String actorUsername,
			String action,
			String targetType,
			String targetId,
			String ipAddress,
			String userAgent,
			String details,
			Instant createdAt
	) {

		public static AuditLogResponse from(AuditLog log) {
			return new AuditLogResponse(
					log.id(),
					log.actorUserId(),
					log.actorUsername(),
					log.action(),
					log.targetType(),
					log.targetId(),
					log.ipAddress(),
					log.userAgent(),
					log.details(),
					log.createdAt()
			);
		}

	}

	public record AuditLogPageResponse(
			List<AuditLogResponse> items,
			int page,
			int pageSize,
			long totalItems,
			int totalPages
	) {

		public AuditLogPageResponse {
			items = items == null ? List.of() : List.copyOf(items);
		}

		public static AuditLogPageResponse from(AuditLogPage page) {
			return new AuditLogPageResponse(
					page.items().stream().map(AuditLogResponse::from).toList(),
					page.page(),
					page.pageSize(),
					page.totalItems(),
					page.totalPages()
			);
		}

	}

	public record RealmImportResponse(
			UUID realmId,
			String realmSlug,
			String strategy,
			int createdCount,
			int updatedCount,
			int skippedCount,
			int totalProcessed
	) {

		public static RealmImportResponse from(RealmImportSummary summary) {
			return new RealmImportResponse(
					summary.realmId(),
					summary.realmSlug(),
					summary.strategy().name(),
					summary.createdCount(),
					summary.updatedCount(),
					summary.skippedCount(),
					summary.totalProcessed()
			);
		}

	}

}
