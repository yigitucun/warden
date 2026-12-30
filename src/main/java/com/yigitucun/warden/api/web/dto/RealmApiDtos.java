package com.yigitucun.warden.api.web.dto;

import java.time.Instant;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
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
							realm.mfaRequired(),
							realm.passkeysEnabled(),
							realm.requireNonVerifiableCallbackConfirmation(),
							realm.emailMfaEnabled(),
							realm.emailMfaCodeLength(),
							realm.emailMfaCodeLifetimeMinutes(),
							realm.mfaPolicy() != null ? realm.mfaPolicy().name() : null,
							realm.subFormat() != null ? realm.subFormat().name() : null,
							realm.totpMfaEnabled(),
							realm.recoveryCodesEnabled(),
							realm.webauthnMfaEnabled(),
							realm.trustedDeviceEnabled(),
							realm.trustedDeviceTtlDays(),
							realm.passwordHistoryCount()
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
							realm.passwordlessMagicLinkEnabled(),
							realm.accountLinkingMode() != null ? realm.accountLinkingMode().name() : null,
							realm.allowSelfServiceAccountLinking(),
							realm.homeRealmDiscoveryEnabled()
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
			Boolean mfaRequired,
			Boolean passkeysEnabled,
			String mfaPolicy,
			Boolean totpMfaEnabled,
			Boolean recoveryCodesEnabled,
			Boolean webauthnMfaEnabled,
			Boolean trustedDeviceEnabled,
			Integer trustedDeviceTtlDays,
			Integer passwordHistoryCount
	) {

		public SecurityPolicyPatch(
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
			this(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					null,
					null,
					null,
					null,
					null,
					null,
					null,
					null
			);
		}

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
			Boolean passwordlessMagicLinkEnabled,
			String accountLinkingMode,
			Boolean allowSelfServiceAccountLinking,
			Boolean homeRealmDiscoveryEnabled
	) {

		public SelfServicePatch(
				Boolean registrationEnabled,
				Boolean emailVerificationRequired,
				Boolean passwordResetEnabled,
				String accessMode,
				Boolean allowlistEnabled,
				Boolean emailVerificationLinkEnabled,
				Boolean emailVerificationCodeEnabled,
				Boolean passwordlessEmailOtpEnabled,
				Boolean passwordlessMagicLinkEnabled,
				String accountLinkingMode,
				Boolean allowSelfServiceAccountLinking
		) {
			this(
					registrationEnabled,
					emailVerificationRequired,
					passwordResetEnabled,
					accessMode,
					allowlistEnabled,
					emailVerificationLinkEnabled,
					emailVerificationCodeEnabled,
					passwordlessEmailOtpEnabled,
					passwordlessMagicLinkEnabled,
					accountLinkingMode,
					allowSelfServiceAccountLinking,
					null
			);
		}

		public SelfServicePatch(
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
			this(
					registrationEnabled,
					emailVerificationRequired,
					passwordResetEnabled,
					accessMode,
					allowlistEnabled,
					emailVerificationLinkEnabled,
					emailVerificationCodeEnabled,
					passwordlessEmailOtpEnabled,
					passwordlessMagicLinkEnabled,
					null,
					null,
					null
			);
		}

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
					null,
					null,
					null,
					null
			);
		}

	}

}
