package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.branding.application.BrandingTextResolver;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemePresets;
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
			BrandingThemeConfig themeConfig,
			BrandingThemeConfig effectiveTheme,
			BrandingTextOverrides textOverrides,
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
					branding.themeConfig(),
					branding.resolveEffectiveTheme(),
					branding.textOverrides(),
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
			String footerText,
			BrandingThemeConfig themeConfig,
			BrandingTextOverrides textOverrides
	) {

		public PutBrandingRequest(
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
			this(
					displayName,
					logoUrl,
					logoDarkUrl,
					faviconUrl,
					primaryColorLight,
					primaryColorDark,
					pageBgLight,
					pageBgDark,
					cardBgLight,
					cardBgDark,
					borderRadius,
					supportUrl,
					privacyUrl,
					termsUrl,
					footerText,
					null,
					null
			);
		}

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
					this.footerText,
					this.themeConfig,
					this.textOverrides
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BrandingPresetResponse(
			String id,
			String name,
			String description,
			BrandingThemeConfig themeConfig
	) {

		public static BrandingPresetResponse from(BrandingThemePresets.ThemePreset preset) {
			return new BrandingPresetResponse(
					preset.id(),
					preset.name(),
					preset.description(),
					preset.themeConfig()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BrandingFontResponse(
			String id,
			String name,
			String displayName,
			String category,
			String cssFamily,
			boolean selfHosted
	) {

		public static BrandingFontResponse from(BrandingFontFamily font) {
			return new BrandingFontResponse(
					font.id(),
					font.name(),
					font.displayName(),
					font.category(),
					font.cssFamily(),
					font.isSelfHosted()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BrandingMetadataResponse(
			List<BrandingPresetResponse> presets,
			List<BrandingFontResponse> fonts,
			List<String> supportedScreens,
			List<String> supportedFields,
			List<String> allowedTemplateVariables
	) {

		public static BrandingMetadataResponse create() {
			List<BrandingPresetResponse> presets = BrandingThemePresets.all().stream()
					.map(BrandingPresetResponse::from)
					.toList();
			List<BrandingFontResponse> fonts = java.util.Arrays.stream(BrandingFontFamily.values())
					.map(BrandingFontResponse::from)
					.toList();
			return new BrandingMetadataResponse(
					presets,
					fonts,
					BrandingTextOverrides.SUPPORTED_SCREENS,
					BrandingTextOverrides.SUPPORTED_FIELDS,
					BrandingTextResolver.ALLOWED_TEMPLATE_VARIABLES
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
