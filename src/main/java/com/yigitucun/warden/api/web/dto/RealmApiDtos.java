package com.yigitucun.warden.api.web.dto;

import java.time.Instant;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.realm.application.RealmConfigDocument;
import com.yigitucun.warden.realm.domain.Realm;

public final class RealmApiDtos {

	private RealmApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record RealmResponse(
			String slug,
			String displayName,
			boolean enabled,
			RealmConfigDocument.SecurityPolicyConfig securityPolicy,
			RealmConfigDocument.SelfServiceConfig selfService,
			Instant createdAt,
			Instant updatedAt
	) {

		public static RealmResponse from(Realm realm) {
			return new RealmResponse(
					realm.name(),
					realm.displayName(),
					realm.enabled(),
					new RealmConfigDocument.SecurityPolicyConfig(
							realm.passwordMinLength(),
							realm.passwordRequireUppercase(),
							realm.passwordRequireLowercase(),
							realm.passwordRequireDigit(),
							realm.passwordRequireSpecial(),
							realm.bruteForceEnabled(),
							realm.maxLoginFailures(),
							realm.lockoutDurationSeconds(),
							realm.mfaRequired()
					),
					new RealmConfigDocument.SelfServiceConfig(
							realm.registrationEnabled(),
							realm.emailVerificationRequired(),
							realm.passwordResetEnabled(),
							realm.accessMode().name(),
							realm.allowlistEnabled(),
							realm.emailVerificationLinkEnabled(),
							realm.emailVerificationCodeEnabled(),
							realm.passwordlessEmailOtpEnabled(),
							realm.passwordlessMagicLinkEnabled()
					),
					realm.createdAt(),
					realm.updatedAt()
			);
		}

	}

	public record CreateRealmRequest(
			String slug,
			String displayName,
			Boolean enabled,
			SecurityPolicyPatch securityPolicy,
			SelfServicePatch selfService
	) {
	}

	public record PatchRealmRequest(
			String slug,
			String displayName,
			Boolean enabled,
			SecurityPolicyPatch securityPolicy,
			SelfServicePatch selfService
	) {
	}

	public record SecurityPolicyPatch(
			Integer passwordMinLength,
			Boolean passwordRequireUppercase,
			Boolean passwordRequireLowercase,
			Boolean passwordRequireDigit,
			Boolean passwordRequireSpecial,
			Boolean bruteForceEnabled,
			Integer maxLoginFailures,
			Integer lockoutDurationSeconds,
			Boolean mfaRequired
	) {
	}

	public record SelfServicePatch(
			Boolean registrationEnabled,
			Boolean emailVerificationRequired,
			Boolean passwordResetEnabled,
			String accessMode,
			Boolean allowlistEnabled,
			Boolean emailVerificationLinkEnabled,
			Boolean emailVerificationCodeEnabled,
			Boolean passwordlessEmailOtpEnabled,
			Boolean passwordlessMagicLinkEnabled
	) {

		public SelfServicePatch(
				Boolean registrationEnabled,
				Boolean emailVerificationRequired,
				Boolean passwordResetEnabled,
				String accessMode,
				Boolean allowlistEnabled
		) {
			this(
					registrationEnabled,
					emailVerificationRequired,
					passwordResetEnabled,
					accessMode,
					allowlistEnabled,
					null,
					null,
					null,
					null
			);
		}

	}

}
