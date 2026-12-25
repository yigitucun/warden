package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;

import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientCreatedResponse;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientResponse;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientSecretRotationResponse;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.CreateClientRequest;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.PatchClientRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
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
@RequestMapping(path = "/api/v1/realms/{realm}/clients", produces = MediaType.APPLICATION_JSON_VALUE)
public class ClientApiController {

	private final RealmService realmService;
	private final OAuth2ClientService clientService;
	private final AdminApiAuditHelper auditHelper;

	public ClientApiController(
			RealmService realmService,
			OAuth2ClientService clientService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.clientService = clientService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<ClientResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.clientService.findAllByRealm(realm.id()).stream()
				.map(ClientResponse::from)
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ResponseEntity<ClientCreatedResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateClientRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);

		List<String> authMethods = body.authenticationMethods() != null
				? body.authenticationMethods()
				: List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC);
		boolean isPublic = authMethods.contains(OAuth2ClientService.AUTH_METHOD_NONE);
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				body.clientName(),
				authMethods,
				body.grantTypes(),
				body.redirectUris() != null ? body.redirectUris() : List.of(),
				body.postLogoutRedirectUris() != null ? body.postLogoutRedirectUris() : List.of(),
				body.scopes() != null ? body.scopes() : List.of(),
				body.requirePkce() != null ? body.requirePkce() : isPublic,
				Boolean.TRUE.equals(body.requireConsent()),
				Boolean.TRUE.equals(body.includeGroupsClaim()),
				body.accessTokenTtlSeconds() != null
						? body.accessTokenTtlSeconds()
						: OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
				body.refreshTokenTtlSeconds() != null
						? body.refreshTokenTtlSeconds()
						: OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
				OAuth2ApplicationType.parse(body.applicationType()),
				body.firstParty() == null || body.firstParty(),
				body.description(),
				body.allowedWebOrigins() != null ? body.allowedWebOrigins() : List.of(),
				body.applicationLoginUri(),
				body.nonVerifiableCallbackOverride(),
				body.jwkSetUrl(),
				body.tokenEndpointAuthSigningAlg(),
				body.x509CertificateSubjectDn()
		);

		boolean callerProvidedSecret = body.clientSecret() != null && !body.clientSecret().isBlank();
		OAuth2ClientWithSecret created = this.clientService.createWithSecret(
				realm.id(), body.clientId(), settings, body.clientSecret());
		OAuth2Client client = created.client();
		if (body.enabled() != null && !body.enabled()) {
			client = this.clientService.setEnabled(realm.id(), client.id(), false);
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.CLIENT_CREATED,
				"OAUTH2_CLIENT",
				client.id().toString(),
				request,
				client.clientId()
		);
		String returnedSecret = callerProvidedSecret ? null : created.rawClientSecret();
		URI location = URI.create(
				"/api/v1/realms/" + realm.name() + "/clients/" + UriUtils.encodePathSegment(client.clientId(), UTF_8));
		return ResponseEntity.created(location).body(ClientCreatedResponse.from(client, returnedSecret));
	}

	@GetMapping("/{clientId}")
	public ClientResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client client = getClientByClientIdOrNotFound(realm, clientId);
		return ClientResponse.from(client);
	}

	@PatchMapping(path = "/{clientId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ClientResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId,
			@RequestBody PatchClientRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client existing = getClientByClientIdOrNotFound(realm, clientId);

		boolean settingsModified = body.clientName() != null
				|| body.clientSecret() != null
				|| body.authenticationMethods() != null
				|| body.grantTypes() != null
				|| body.redirectUris() != null
				|| body.postLogoutRedirectUris() != null
				|| body.scopes() != null
				|| body.requirePkce() != null
				|| body.requireConsent() != null
				|| body.includeGroupsClaim() != null
				|| body.accessTokenTtlSeconds() != null
				|| body.refreshTokenTtlSeconds() != null
				|| body.applicationType() != null
				|| body.firstParty() != null
				|| body.description() != null
				|| body.allowedWebOrigins() != null
				|| body.applicationLoginUri() != null
				|| body.nonVerifiableCallbackOverride() != null
				|| body.jwkSetUrl() != null
				|| body.tokenEndpointAuthSigningAlg() != null
				|| body.x509CertificateSubjectDn() != null;

		OAuth2Client updated = existing;
		if (settingsModified) {
			OAuth2ClientSettings merged = new OAuth2ClientSettings(
					body.clientName() != null ? body.clientName() : existing.clientName(),
					body.authenticationMethods() != null ? body.authenticationMethods() : existing.authenticationMethods(),
					body.grantTypes() != null ? body.grantTypes() : existing.grantTypes(),
					body.redirectUris() != null ? body.redirectUris() : existing.redirectUris(),
					body.postLogoutRedirectUris() != null
							? body.postLogoutRedirectUris()
							: existing.postLogoutRedirectUris(),
					body.scopes() != null ? body.scopes() : existing.scopes(),
					body.requirePkce() != null ? body.requirePkce() : existing.requirePkce(),
					body.requireConsent() != null ? body.requireConsent() : existing.requireConsent(),
					body.includeGroupsClaim() != null ? body.includeGroupsClaim() : existing.includeGroupsClaim(),
					body.accessTokenTtlSeconds() != null
							? body.accessTokenTtlSeconds()
							: existing.accessTokenTtlSeconds(),
					body.refreshTokenTtlSeconds() != null
							? body.refreshTokenTtlSeconds()
							: existing.refreshTokenTtlSeconds(),
					body.applicationType() != null
							? OAuth2ApplicationType.parse(body.applicationType())
							: existing.applicationType(),
					body.firstParty() != null ? body.firstParty() : existing.firstParty(),
					body.description() != null ? body.description() : existing.description(),
					body.allowedWebOrigins() != null ? body.allowedWebOrigins() : existing.allowedWebOrigins(),
					body.applicationLoginUri() != null ? body.applicationLoginUri() : existing.applicationLoginUri(),
					body.nonVerifiableCallbackOverride() != null
							? body.nonVerifiableCallbackOverride()
							: existing.nonVerifiableCallbackOverride(),
					body.jwkSetUrl() != null ? body.jwkSetUrl() : existing.jwkSetUrl(),
					body.tokenEndpointAuthSigningAlg() != null
							? body.tokenEndpointAuthSigningAlg()
							: existing.tokenEndpointAuthSigningAlg(),
					body.x509CertificateSubjectDn() != null
							? body.x509CertificateSubjectDn()
							: existing.x509CertificateSubjectDn()
			);
			updated = this.clientService.update(realm.id(), existing.id(), merged, body.clientSecret());
		}

		boolean statusToggled = false;
		if (body.enabled() != null && body.enabled() != updated.enabled()) {
			updated = this.clientService.setEnabled(realm.id(), updated.id(), body.enabled());
			statusToggled = true;
			this.auditHelper.record(
					realm.id(),
					authentication,
					updated.enabled() ? AuditAction.CLIENT_ENABLED : AuditAction.CLIENT_DISABLED,
					"OAUTH2_CLIENT",
					updated.id().toString(),
					request,
					updated.clientId()
			);
		}

		if (settingsModified || !statusToggled) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.CLIENT_UPDATED,
					"OAUTH2_CLIENT",
					updated.id().toString(),
					request,
					updated.clientId()
			);
		}
		return ClientResponse.from(updated);
	}

	@DeleteMapping("/{clientId}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client existing = getClientByClientIdOrNotFound(realm, clientId);
		this.clientService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.CLIENT_DELETED,
				"OAUTH2_CLIENT",
				existing.id().toString(),
				request,
				existing.clientId()
		);
		return ResponseEntity.noContent().build();
	}

	@PostMapping("/{clientId}/rotate-secret")
	public ClientSecretRotationResponse rotateSecret(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client existing = getClientByClientIdOrNotFound(realm, clientId);
		OAuth2ClientWithSecret rotated = this.clientService.rotateSecret(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.CLIENT_SECRET_ROTATED,
				"OAUTH2_CLIENT",
				rotated.client().id().toString(),
				request,
				rotated.client().clientId()
		);
		return new ClientSecretRotationResponse(
				rotated.client().clientId(),
				rotated.rawClientSecret(),
				rotated.client().updatedAt()
		);
	}

	private OAuth2Client getClientByClientIdOrNotFound(Realm realm, String clientId) {
		return this.clientService.findByClientId(realm.id(), clientId)
				.orElseThrow(() -> new OAuth2ClientNotFoundException("OAuth2 client not found: " + clientId));
	}

}
