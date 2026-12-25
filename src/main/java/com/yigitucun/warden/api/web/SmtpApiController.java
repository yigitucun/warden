package com.yigitucun.warden.api.web;

import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.PutSmtpSettingsRequest;
import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.SmtpSettingsResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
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
@RequestMapping(path = "/api/v1/realms/{realm}/smtp", produces = MediaType.APPLICATION_JSON_VALUE)
public class SmtpApiController {

	private final RealmService realmService;
	private final RealmSmtpService realmSmtpService;
	private final AdminApiAuditHelper auditHelper;

	public SmtpApiController(
			RealmService realmService,
			RealmSmtpService realmSmtpService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.realmSmtpService = realmSmtpService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public SmtpSettingsResponse get(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return SmtpSettingsResponse.from(this.realmSmtpService.getOrDefaults(realm.id()));
	}

	@PutMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public SmtpSettingsResponse put(
			@PathVariable("realm") String realmSlug,
			@RequestBody PutSmtpSettingsRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		boolean enabled = body.enabled() != null && body.enabled();
		int port = body.port() != null ? body.port() : RealmSmtpSettings.DEFAULT_PORT;
		boolean starttlsEnabled = body.starttlsEnabled() == null || body.starttlsEnabled();
		boolean sslEnabled = body.sslEnabled() != null && body.sslEnabled();

		RealmSmtpSettings saved = this.realmSmtpService.saveProviderSettings(
				realm.id(),
				enabled,
				EmailProviderType.parse(body.providerType()),
				body.providerRegion(),
				body.providerDomain(),
				body.apiKey(),
				Boolean.TRUE.equals(body.clearApiKey()),
				body.host(),
				port,
				body.username(),
				body.password(),
				Boolean.TRUE.equals(body.clearPassword()),
				body.fromAddress(),
				body.fromName(),
				starttlsEnabled,
				sslEnabled
		);
		String details = "provider=" + saved.providerType().name()
				+ ", enabled=" + saved.enabled()
				+ ", host=" + (saved.effectiveSmtpHost() != null ? saved.effectiveSmtpHost() : "-")
				+ ", port=" + saved.port();
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.SMTP_SETTINGS_UPDATED,
				"REALM_SMTP",
				realm.id().toString(),
				request,
				details
		);
		return SmtpSettingsResponse.from(saved);
	}

}
