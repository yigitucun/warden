package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;

import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.CreateIdentityProviderRequest;
import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.IdentityProviderResponse;
import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.PatchIdentityProviderRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.realm.application.RealmService;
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
import org.springframework.web.util.UriUtils;

import static java.nio.charset.StandardCharsets.UTF_8;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/identity-providers", produces = MediaType.APPLICATION_JSON_VALUE)
public class IdentityProviderApiController {

	private final RealmService realmService;
	private final IdentityProviderService identityProviderService;
	private final AdminApiAuditHelper auditHelper;

	public IdentityProviderApiController(
			RealmService realmService,
			IdentityProviderService identityProviderService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.identityProviderService = identityProviderService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<IdentityProviderResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.identityProviderService.findAllByRealm(realm.id()).stream()
				.map(IdentityProviderResponse::from)
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<IdentityProviderResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateIdentityProviderRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		IdentityProviderPreset preset = IdentityProviderPreset.parse(body.preset());
		boolean enabled = body.enabled() == null || body.enabled();
		boolean autoCreateUsers = body.autoCreateUsers() != null && body.autoCreateUsers();

		IdentityProvider created = this.identityProviderService.create(
				realm.id(),
				preset,
				body.alias(),
				body.displayName(),
				enabled,
				body.clientId(),
				body.clientSecret(),
				body.issuerUri(),
				body.authorizationUri(),
				body.tokenUri(),
				body.userInfoUri(),
				body.jwkSetUri(),
				body.scopes(),
				body.userIdAttribute(),
				body.emailAttribute(),
				body.nameAttribute(),
				autoCreateUsers
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.IDP_CONFIGURED,
				"IDENTITY_PROVIDER",
				created.id().toString(),
				request,
				"provider=" + created.alias() + ", enabled=" + created.enabled()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/identity-providers/"
				+ UriUtils.encodePathSegment(created.alias(), UTF_8));
		return ResponseEntity.created(location).body(IdentityProviderResponse.from(created));
	}

	@GetMapping("/{alias}")
	public IdentityProviderResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("alias") String alias
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		IdentityProvider provider = this.identityProviderService.getByAlias(realm.id(), alias);
		return IdentityProviderResponse.from(provider);
	}

	@PatchMapping(path = "/{alias}", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public IdentityProviderResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("alias") String alias,
			@RequestBody PatchIdentityProviderRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		IdentityProvider existing = this.identityProviderService.getByAlias(realm.id(), alias);

		IdentityProvider updated = this.identityProviderService.update(
				realm.id(),
				existing.id(),
				body.displayName() != null ? body.displayName() : existing.displayName(),
				body.clientId() != null ? body.clientId() : existing.clientId(),
				body.clientSecret(),
				body.issuerUri() != null ? body.issuerUri() : existing.issuerUri(),
				body.authorizationUri() != null ? body.authorizationUri() : existing.authorizationUri(),
				body.tokenUri() != null ? body.tokenUri() : existing.tokenUri(),
				body.userInfoUri() != null ? body.userInfoUri() : existing.userInfoUri(),
				body.jwkSetUri() != null ? body.jwkSetUri() : existing.jwkSetUri(),
				body.scopes() != null ? body.scopes() : existing.scopes(),
				body.userIdAttribute() != null ? body.userIdAttribute() : existing.userIdAttribute(),
				body.emailAttribute() != null ? body.emailAttribute() : existing.emailAttribute(),
				body.nameAttribute() != null ? body.nameAttribute() : existing.nameAttribute(),
				body.autoCreateUsers() != null ? body.autoCreateUsers() : existing.autoCreateUsers()
		);
		if (body.enabled() != null && body.enabled() != updated.enabled()) {
			updated = this.identityProviderService.setEnabled(realm.id(), updated.id(), body.enabled());
		}

		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.IDP_CONFIGURED,
				"IDENTITY_PROVIDER",
				updated.id().toString(),
				request,
				"provider=" + updated.alias() + ", enabled=" + updated.enabled()
		);
		return IdentityProviderResponse.from(updated);
	}

	@DeleteMapping("/{alias}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("alias") String alias,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		IdentityProvider existing = this.identityProviderService.getByAlias(realm.id(), alias);
		this.identityProviderService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.IDP_DELETED,
				"IDENTITY_PROVIDER",
				existing.id().toString(),
				request,
				"provider=" + existing.alias()
		);
		return ResponseEntity.noContent().build();
	}

}
