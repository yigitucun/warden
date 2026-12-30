package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;

import com.yigitucun.warden.api.web.dto.RealmApiDtos.CreateRealmRequest;
import com.yigitucun.warden.api.web.dto.RealmApiDtos.PatchRealmRequest;
import com.yigitucun.warden.api.web.dto.RealmApiDtos.RealmResponse;
import com.yigitucun.warden.api.web.dto.RealmApiDtos.SecurityPolicyPatch;
import com.yigitucun.warden.api.web.dto.RealmApiDtos.SelfServicePatch;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms", produces = MediaType.APPLICATION_JSON_VALUE)
public class RealmApiController {

	private final RealmService realmService;
	private final AdminApiAuditHelper auditHelper;

	public RealmApiController(RealmService realmService, AdminApiAuditHelper auditHelper) {
		this.realmService = realmService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<RealmResponse> list() {
		return this.realmService.findAll().stream()
				.map(RealmResponse::from)
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ResponseEntity<RealmResponse> create(
			@RequestBody CreateRealmRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.create(body.slug(), body.displayName());
		if (body.securityPolicy() != null) {
			realm = applySecurityPolicy(realm, body.securityPolicy());
		}
		if (body.selfService() != null) {
			realm = applySelfService(realm, body.selfService());
		}
		if (body.enabled() != null && !body.enabled()) {
			realm = this.realmService.setEnabled(realm.id(), false);
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.REALM_CREATED,
				"REALM",
				realm.id().toString(),
				request,
				realm.name()
		);
		return ResponseEntity.created(URI.create("/api/v1/realms/" + realm.name()))
				.body(RealmResponse.from(realm));
	}

	@GetMapping("/{realm}")
	public RealmResponse get(@PathVariable("realm") String realmSlug) {
		return RealmResponse.from(this.realmService.getByName(realmSlug));
	}

	@PatchMapping(path = "/{realm}", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public RealmResponse patch(
			@PathVariable("realm") String realmSlug,
			@RequestBody PatchRealmRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		if (body.slug() != null && !body.slug().equals(realm.name())) {
			throw new IllegalArgumentException("Realm slug cannot be changed");
		}

		boolean otherUpdated = false;
		if (body.displayName() != null) {
			realm = this.realmService.update(realm.id(), body.displayName());
			otherUpdated = true;
		}
		if (body.securityPolicy() != null) {
			realm = applySecurityPolicy(realm, body.securityPolicy());
			otherUpdated = true;
		}
		if (body.selfService() != null) {
			realm = applySelfService(realm, body.selfService());
			otherUpdated = true;
		}

		boolean statusToggled = false;
		if (body.enabled() != null && body.enabled() != realm.enabled()) {
			realm = this.realmService.setEnabled(realm.id(), body.enabled());
			statusToggled = true;
			this.auditHelper.record(
					realm.id(),
					authentication,
					realm.enabled() ? AuditAction.REALM_ENABLED : AuditAction.REALM_DISABLED,
					"REALM",
					realm.id().toString(),
					request,
					realm.name()
			);
		}
		else if (body.enabled() != null && !body.enabled() && realm.isMaster()) {
			// Enforce master realm protection consistently
			this.realmService.setEnabled(realm.id(), false);
		}

		if (otherUpdated || !statusToggled) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.REALM_UPDATED,
					"REALM",
					realm.id().toString(),
					request,
					realm.name()
			);
		}
		return RealmResponse.from(realm);
	}

	@DeleteMapping("/{realm}")
	@Transactional
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		this.realmService.delete(realm.id());
		this.auditHelper.record(
				null,
				authentication,
				AuditAction.REALM_DELETED,
				"REALM",
				realm.id().toString(),
				request,
				realm.name()
		);
		return ResponseEntity.noContent().build();
	}

	private Realm applySecurityPolicy(Realm realm, SecurityPolicyPatch patch) {
		Realm updated = this.realmService.updateSecurityPolicy(
				realm.id(),
				patch.passwordMinLength() != null ? patch.passwordMinLength() : realm.passwordMinLength(),
				patch.passwordRequireUppercase() != null ? patch.passwordRequireUppercase() : realm.passwordRequireUppercase(),
				patch.passwordRequireLowercase() != null ? patch.passwordRequireLowercase() : realm.passwordRequireLowercase(),
				patch.passwordRequireDigit() != null ? patch.passwordRequireDigit() : realm.passwordRequireDigit(),
				patch.passwordRequireSpecial() != null ? patch.passwordRequireSpecial() : realm.passwordRequireSpecial(),
				patch.bruteForceEnabled() != null ? patch.bruteForceEnabled() : realm.bruteForceEnabled(),
				patch.maxLoginFailures() != null ? patch.maxLoginFailures() : realm.maxLoginFailures(),
				patch.lockoutDurationSeconds() != null ? patch.lockoutDurationSeconds() : realm.lockoutDurationSeconds(),
				patch.mfaRequired() != null ? patch.mfaRequired() : realm.mfaRequired(),
				patch.passkeysEnabled() != null ? patch.passkeysEnabled() : realm.passkeysEnabled()
		);
		if (patch.mfaPolicy() != null
				|| patch.totpMfaEnabled() != null
				|| patch.recoveryCodesEnabled() != null
				|| patch.webauthnMfaEnabled() != null
				|| patch.trustedDeviceEnabled() != null
				|| patch.trustedDeviceTtlDays() != null) {
			MfaPolicy targetPolicy = (patch.mfaPolicy() != null && !patch.mfaPolicy().isBlank())
					? MfaPolicy.parse(patch.mfaPolicy())
					: updated.mfaPolicy();
			updated = this.realmService.updateMfaSettings(
					updated.id(),
					patch.totpMfaEnabled() != null ? patch.totpMfaEnabled() : updated.totpMfaEnabled(),
					patch.recoveryCodesEnabled() != null ? patch.recoveryCodesEnabled() : updated.recoveryCodesEnabled(),
					patch.webauthnMfaEnabled() != null ? patch.webauthnMfaEnabled() : updated.webauthnMfaEnabled(),
					patch.trustedDeviceEnabled() != null ? patch.trustedDeviceEnabled() : updated.trustedDeviceEnabled(),
					patch.trustedDeviceTtlDays() != null ? patch.trustedDeviceTtlDays() : updated.trustedDeviceTtlDays(),
					targetPolicy
			);
		}
		if (patch.passwordHistoryCount() != null) {
			updated = this.realmService.updatePasswordHistoryCount(updated.id(), patch.passwordHistoryCount());
		}
		return updated;
	}

	private Realm applySelfService(Realm realm, SelfServicePatch patch) {
		AccessMode targetMode = (patch.accessMode() != null && !patch.accessMode().isBlank())
				? AccessMode.parse(patch.accessMode())
				: null;
		boolean targetRegistration = targetMode != null
				? targetMode == AccessMode.OPEN
				: (patch.registrationEnabled() != null ? patch.registrationEnabled() : realm.registrationEnabled());
		boolean targetVerifyLink = patch.emailVerificationLinkEnabled() != null
				? patch.emailVerificationLinkEnabled()
				: realm.emailVerificationLinkEnabled();
		boolean targetVerifyCode = patch.emailVerificationCodeEnabled() != null
				? patch.emailVerificationCodeEnabled()
				: realm.emailVerificationCodeEnabled();
		boolean targetOtpEnabled = patch.passwordlessEmailOtpEnabled() != null
				? patch.passwordlessEmailOtpEnabled()
				: realm.passwordlessEmailOtpEnabled();
		boolean targetMagicEnabled = patch.passwordlessMagicLinkEnabled() != null
				? patch.passwordlessMagicLinkEnabled()
				: realm.passwordlessMagicLinkEnabled();
		Realm updated = this.realmService.updateSelfServiceAndEmailAuthSettings(
				realm.id(),
				targetRegistration,
				patch.emailVerificationRequired() != null ? patch.emailVerificationRequired() : realm.emailVerificationRequired(),
				patch.passwordResetEnabled() != null ? patch.passwordResetEnabled() : realm.passwordResetEnabled(),
				targetVerifyLink,
				targetVerifyCode,
				targetOtpEnabled,
				targetMagicEnabled
		);
		if (targetMode != null || patch.allowlistEnabled() != null) {
			updated = this.realmService.updateAccessSettings(
					updated.id(),
					targetMode != null ? targetMode : updated.accessMode(),
					patch.allowlistEnabled() != null ? patch.allowlistEnabled() : updated.allowlistEnabled()
			);
		}
		if ((patch.accountLinkingMode() != null && !patch.accountLinkingMode().isBlank())
				|| patch.allowSelfServiceAccountLinking() != null) {
			AccountLinkingMode linkingMode = (patch.accountLinkingMode() != null && !patch.accountLinkingMode().isBlank())
					? AccountLinkingMode.parse(patch.accountLinkingMode())
					: updated.accountLinkingMode();
			boolean allowSelfService = patch.allowSelfServiceAccountLinking() != null
					? patch.allowSelfServiceAccountLinking()
					: updated.allowSelfServiceAccountLinking();
			updated = this.realmService.updateAccountLinkingSettings(updated.id(), linkingMode, allowSelfService);
		}
		if (patch.homeRealmDiscoveryEnabled() != null) {
			updated = this.realmService.updateHomeRealmDiscoveryEnabled(
					updated.id(), patch.homeRealmDiscoveryEnabled());
		}
		return updated;
	}

}
