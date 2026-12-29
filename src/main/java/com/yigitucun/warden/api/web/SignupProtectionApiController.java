package com.yigitucun.warden.api.web;

import com.yigitucun.warden.accesscontrol.application.DisposableEmailChecker;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos.SignupProtectionResponse;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos.UpdateSignupProtectionRequest;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(
		path = "/api/v1/realms/{realm}/attack-protection/signup-protection",
		produces = MediaType.APPLICATION_JSON_VALUE
)
public class SignupProtectionApiController {

	private final RealmService realmService;
	private final AttackProtectionSettingsService settingsService;
	private final DisposableEmailChecker disposableEmailChecker;
	private final AdminApiAuditHelper auditHelper;

	public SignupProtectionApiController(
			RealmService realmService,
			AttackProtectionSettingsService settingsService,
			DisposableEmailChecker disposableEmailChecker,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.settingsService = settingsService;
		this.disposableEmailChecker = disposableEmailChecker;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public SignupProtectionResponse get(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		return SignupProtectionResponse.from(settings, this.disposableEmailChecker.domainCount());
	}

	@PutMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public SignupProtectionResponse update(
			@PathVariable("realm") String realmSlug,
			@RequestBody UpdateSignupProtectionRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		RealmAttackProtection existing = this.settingsService.getOrDefaults(realm.id());
		RealmAttackProtection saved = this.settingsService.updateSignupProtection(
				realm.id(),
				body.blockDisposableEmails() != null ? body.blockDisposableEmails() : existing.blockDisposableEmails(),
				body.blockEmailSubaddresses() != null ? body.blockEmailSubaddresses() : existing.blockEmailSubaddresses(),
				body.preventUserEnumeration() != null ? body.preventUserEnumeration() : existing.preventUserEnumeration()
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ATTACK_PROTECTION_UPDATED,
				"REALM_ATTACK_PROTECTION",
				realm.id().toString(),
				request,
				"section=signup_protection"
						+ ", blockDisposableEmails=" + saved.blockDisposableEmails()
						+ ", blockEmailSubaddresses=" + saved.blockEmailSubaddresses()
						+ ", preventUserEnumeration=" + saved.preventUserEnumeration()
		);
		return SignupProtectionResponse.from(saved, this.disposableEmailChecker.domainCount());
	}

}
