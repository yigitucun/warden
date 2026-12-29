package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.role.domain.Role;

public final class RealmResourceApiDtos {

	private RealmResourceApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BrandingResponse(
			String displayName,
			String logoUrl,
			String logoDarkUrl,
			String faviconUrl,
			String primaryColorLight,
			String primaryColorDark,
			String pageBgLight,
			String pageBgDark,
			String cardBgLight,
			String cardBgDark,
			String borderRadius,
			String supportUrl,
			String privacyUrl,
			String termsUrl,
			String footerText,
			boolean customized,
			Instant updatedAt
	) {

		public static BrandingResponse from(RealmBranding branding) {
			return new BrandingResponse(
					branding.displayName(),
					branding.logoUrl(),
					branding.logoDarkUrl(),
					branding.faviconUrl(),
					branding.primaryColorLight(),
					branding.primaryColorDark(),
					branding.pageBgLight(),
					branding.pageBgDark(),
					branding.cardBgLight(),
					branding.cardBgDark(),
					branding.borderRadius(),
					branding.supportUrl(),
					branding.privacyUrl(),
					branding.termsUrl(),
					branding.footerText(),
					branding.isCustomized(),
					branding.updatedAt()
			);
		}

	}

	public record PutBrandingRequest(
			String displayName,
			String logoUrl,
			String logoDarkUrl,
			String faviconUrl,
			String primaryColorLight,
			String primaryColorDark,
			String pageBgLight,
			String pageBgDark,
			String cardBgLight,
			String cardBgDark,
			String borderRadius,
			String supportUrl,
			String privacyUrl,
			String termsUrl,
			String footerText
	) {

		public RealmBrandingUpdate toUpdate() {
			return new RealmBrandingUpdate(
					this.displayName,
					this.logoUrl,
					this.logoDarkUrl,
					this.faviconUrl,
					this.primaryColorLight,
					this.primaryColorDark,
					this.pageBgLight,
					this.pageBgDark,
					this.cardBgLight,
					this.cardBgDark,
					this.borderRadius,
					this.supportUrl,
					this.privacyUrl,
					this.termsUrl,
					this.footerText
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ForwardAuthResponse(
			boolean enabled,
			List<String> allowedHosts,
			Instant updatedAt
	) {

		public ForwardAuthResponse {
			allowedHosts = allowedHosts == null ? List.of() : List.copyOf(allowedHosts);
		}

		public static ForwardAuthResponse from(RealmForwardAuth config) {
			return new ForwardAuthResponse(config.enabled(), config.allowedHosts(), config.updatedAt());
		}

	}

	public record PutForwardAuthRequest(
			Boolean enabled,
			List<String> allowedHosts
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record RoleResponse(
			String name,
			String description,
			Instant createdAt,
			List<String> permissions
	) {

		public RoleResponse {
			permissions = permissions == null ? List.of() : List.copyOf(permissions);
		}

		public RoleResponse(String name, String description, Instant createdAt) {
			this(name, description, createdAt, List.of());
		}

		public static RoleResponse from(Role role) {
			return new RoleResponse(role.name(), role.description(), role.createdAt(), List.of());
		}

		public static RoleResponse from(Role role, List<String> permissions) {
			return new RoleResponse(role.name(), role.description(), role.createdAt(), permissions);
		}

	}

	public record CreateRoleRequest(
			String name,
			String description
	) {
	}

	public record PatchRoleRequest(
			String description
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record GroupResponse(
			String name,
			String description,
			List<String> roles,
			Instant createdAt,
			Instant updatedAt
	) {

		public GroupResponse {
			roles = roles == null ? List.of() : List.copyOf(roles);
		}

		public static GroupResponse from(Group group, List<String> roleNames) {
			return new GroupResponse(group.name(), group.description(), roleNames, group.createdAt(), group.updatedAt());
		}

	}

	public record CreateGroupRequest(
			String name,
			String description,
			List<String> roles
	) {
	}

	public record PatchGroupRequest(
			String name,
			String description
	) {
	}

}
