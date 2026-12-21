package com.yigitucun.warden.api.web;

import java.util.List;

import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.ForwardAuthResponse;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.PutForwardAuthRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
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
@RequestMapping(path = "/api/v1/realms/{realm}/forward-auth", produces = MediaType.APPLICATION_JSON_VALUE)
public class ForwardAuthApiController {

	private final RealmService realmService;
	private final RealmForwardAuthService forwardAuthService;
	private final AdminApiAuditHelper auditHelper;

	public ForwardAuthApiController(
			RealmService realmService,
			RealmForwardAuthService forwardAuthService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.forwardAuthService = forwardAuthService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public ForwardAuthResponse get(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return ForwardAuthResponse.from(this.forwardAuthService.getOrDefaults(realm.id()));
	}

	@PutMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ForwardAuthResponse put(
			@PathVariable("realm") String realmSlug,
			@RequestBody PutForwardAuthRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		boolean enabled = Boolean.TRUE.equals(body.enabled());
		List<String> allowedHosts = body.allowedHosts() != null ? body.allowedHosts() : List.of();
		RealmForwardAuth saved = this.forwardAuthService.save(realm.id(), enabled, allowedHosts);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.REALM_FORWARD_AUTH_UPDATED,
				"REALM_FORWARD_AUTH",
				realm.id().toString(),
				request,
				"enabled=" + saved.enabled() + ", hosts=" + saved.allowedHosts().size()
		);
		return ForwardAuthResponse.from(saved);
	}

}
