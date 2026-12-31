package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClaimTemplateDto;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientConnectionsResponse;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientCreatedResponse;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientIdentityProviderConnectionInput;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientResponse;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.ClientSecretRotationResponse;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.CreateClientRequest;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.PatchClientRequest;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.UpdateClientConnectionsRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClaimTemplateValidationException;
import com.yigitucun.warden.client.application.ClientApplicationIdsValidator;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.ClientConnectionValidationException;
import com.yigitucun.warden.client.application.ClientConnectionValidationException.ErrorCode;
import com.yigitucun.warden.client.application.ClientConnectionsView;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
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
import org.springframework.web.bind.annotation.PutMapping;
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
	private final ClientConnectionService clientConnectionService;
	private final IdentityProviderService identityProviderService;
	private final AdminApiAuditHelper auditHelper;

	public ClientApiController(
			RealmService realmService,
			OAuth2ClientService clientService,
			ClientConnectionService clientConnectionService,
			IdentityProviderService identityProviderService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.clientService = clientService;
		this.clientConnectionService = clientConnectionService;
		this.identityProviderService = identityProviderService;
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
		String normalizedFingerprints = ClientApplicationIdsValidator
				.normalizeAndroidSha256Fingerprints(body.androidSha256Fingerprints());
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
				body.x509CertificateSubjectDn(),
				body.iosTeamId(),
				body.iosBundleId(),
				body.androidPackageName(),
				normalizedFingerprints,
				ClientLoginExperience.parse(body.loginExperience()),
				Boolean.TRUE.equals(body.allowAnyOrgM2m()),
				Boolean.TRUE.equals(body.showOrgPrompt()),
				body.backchannelLogoutUri(),
				Boolean.TRUE.equals(body.backchannelLogoutSessionRequired()),
				toClaimTemplateRules(body.claimTemplates())
		);

		boolean callerProvidedSecret = body.clientSecret() != null && !body.clientSecret().isBlank();
		boolean enabled = body.enabled() == null || body.enabled();
		OAuth2ClientWithSecret created = this.clientService.createWithSecret(
				realm.id(),
				body.clientId(),
				settings,
				body.clientSecret(),
				enabled,
				saved -> this.auditHelper.record(
						realm.id(),
						authentication,
						AuditAction.CLIENT_CREATED,
						"CLIENT",
						saved.id().toString(),
						request,
						saved.clientId()
				)
		);
		OAuth2Client client = created.client();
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
				|| body.x509CertificateSubjectDn() != null
				|| body.iosTeamId() != null
				|| body.iosBundleId() != null
				|| body.androidPackageName() != null
				|| body.androidSha256Fingerprints() != null
				|| body.loginExperience() != null
				|| body.allowAnyOrgM2m() != null
				|| body.showOrgPrompt() != null
				|| body.backchannelLogoutUri() != null
				|| body.backchannelLogoutSessionRequired() != null
				|| body.claimTemplates() != null;

		OAuth2Client updated;
		if (settingsModified) {
			String patchedFingerprints = body.androidSha256Fingerprints() != null
					? ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(body.androidSha256Fingerprints())
					: existing.androidSha256Fingerprints();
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
							: existing.x509CertificateSubjectDn(),
					body.iosTeamId() != null ? body.iosTeamId() : existing.iosTeamId(),
					body.iosBundleId() != null ? body.iosBundleId() : existing.iosBundleId(),
					body.androidPackageName() != null ? body.androidPackageName() : existing.androidPackageName(),
					patchedFingerprints,
					body.loginExperience() != null
							? ClientLoginExperience.parse(body.loginExperience())
							: existing.loginExperience(),
					body.allowAnyOrgM2m() != null ? body.allowAnyOrgM2m() : existing.allowAnyOrgM2m(),
					body.showOrgPrompt() != null ? body.showOrgPrompt() : existing.showOrgPrompt(),
					body.backchannelLogoutUri() != null
							? body.backchannelLogoutUri()
							: existing.backchannelLogoutUri(),
					body.backchannelLogoutSessionRequired() != null
							? body.backchannelLogoutSessionRequired()
							: existing.backchannelLogoutSessionRequired(),
					body.claimTemplates() != null
							? toClaimTemplateRules(body.claimTemplates())
							: existing.claimTemplates()
			);
			updated = this.clientService.update(
					realm.id(),
					existing.id(),
					merged,
					body.clientSecret(),
					body.enabled(),
					(before, after) -> {
						if (body.enabled() != null && before.enabled() != after.enabled()) {
							this.auditHelper.record(
									realm.id(),
									authentication,
									after.enabled() ? AuditAction.CLIENT_ENABLED : AuditAction.CLIENT_DISABLED,
									"CLIENT",
									after.id().toString(),
									request,
									after.clientId()
							);
						}
						this.auditHelper.record(
								realm.id(),
								authentication,
								AuditAction.CLIENT_UPDATED,
								"CLIENT",
								after.id().toString(),
								request,
								after.clientId()
						);
					}
			);
		}
		else if (body.enabled() != null) {
			updated = this.clientService.setEnabled(
					realm.id(),
					existing.id(),
					body.enabled(),
					(before, after) -> {
						if (before.enabled() != after.enabled()) {
							this.auditHelper.record(
									realm.id(),
									authentication,
									after.enabled() ? AuditAction.CLIENT_ENABLED : AuditAction.CLIENT_DISABLED,
									"CLIENT",
									after.id().toString(),
									request,
									after.clientId()
							);
						}
						else {
							this.auditHelper.record(
									realm.id(),
									authentication,
									AuditAction.CLIENT_UPDATED,
									"CLIENT",
									after.id().toString(),
									request,
									after.clientId()
							);
						}
					}
			);
		}
		else {
			updated = existing;
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.CLIENT_UPDATED,
					"CLIENT",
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
				"CLIENT",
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
				"CLIENT",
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

	@GetMapping("/{clientId}/connections")
	public ClientConnectionsResponse getConnections(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client client = getClientByClientIdOrNotFound(realm, clientId);
		return ClientConnectionsResponse.from(
				this.clientConnectionService.getClientConnectionsView(realm.id(), client.id()));
	}

	@PutMapping(path = "/{clientId}/connections", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ClientConnectionsResponse putConnections(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId,
			@RequestBody UpdateClientConnectionsRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new ClientConnectionValidationException(ErrorCode.INVALID_INPUT, "Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client client = getClientByClientIdOrNotFound(realm, clientId);

		boolean passwordEnabled = body.passwordEnabled() == null || body.passwordEnabled();
		boolean passkeyEnabled = body.passkeyEnabled() == null || body.passkeyEnabled();
		Map<UUID, Boolean> idpOverrides = resolveIdpOverrides(realm, body.identityProviders());

		ClientConnectionsView updated = this.clientConnectionService.updateConnections(
				realm.id(), client.id(), passwordEnabled, passkeyEnabled, idpOverrides, true);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.CLIENT_CONNECTIONS_UPDATED,
				"CLIENT",
				client.id().toString(),
				request,
				client.clientId()
		);
		return ClientConnectionsResponse.from(updated);
	}

	@PatchMapping(path = "/{clientId}/connections", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ClientConnectionsResponse patchConnections(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId,
			@RequestBody UpdateClientConnectionsRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new ClientConnectionValidationException(ErrorCode.INVALID_INPUT, "Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client client = getClientByClientIdOrNotFound(realm, clientId);
		ClientConnectionsView current =
				this.clientConnectionService.getClientConnectionsView(realm.id(), client.id());

		boolean passwordEnabled = body.passwordEnabled() != null
				? body.passwordEnabled()
				: current.passwordClientEnabled();
		boolean passkeyEnabled = body.passkeyEnabled() != null
				? body.passkeyEnabled()
				: current.passkeyClientEnabled();
		Map<UUID, Boolean> idpOverrides = resolveIdpOverrides(realm, body.identityProviders());

		ClientConnectionsView updated = this.clientConnectionService.updateConnections(
				realm.id(), client.id(), passwordEnabled, passkeyEnabled, idpOverrides, false);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.CLIENT_CONNECTIONS_UPDATED,
				"CLIENT",
				client.id().toString(),
				request,
				client.clientId()
		);
		return ClientConnectionsResponse.from(updated);
	}

	private Map<UUID, Boolean> resolveIdpOverrides(
			Realm realm,
			List<ClientIdentityProviderConnectionInput> inputs
	) {
		if (inputs == null || inputs.isEmpty()) {
			return Map.of();
		}
		Map<UUID, IdentityProvider> byId = new LinkedHashMap<>();
		Map<String, IdentityProvider> byAlias = new LinkedHashMap<>();
		for (IdentityProvider idp : this.identityProviderService.findAllByRealm(realm.id())) {
			byId.put(idp.id(), idp);
			byAlias.put(idp.alias().toLowerCase(Locale.ROOT), idp);
		}
		Map<UUID, Boolean> overrides = new LinkedHashMap<>();
		for (ClientIdentityProviderConnectionInput input : inputs) {
			if (input == null) {
				throw new ClientConnectionValidationException(
						ErrorCode.INVALID_INPUT, "Identity provider connection entry must not be null");
			}
			if (input.enabled() == null) {
				throw new ClientConnectionValidationException(
						ErrorCode.INVALID_INPUT, "Identity provider 'enabled' flag is required");
			}
			IdentityProvider resolved;
			if (input.idpId() != null) {
				resolved = byId.get(input.idpId());
				if (resolved == null) {
					throw new ClientConnectionValidationException(
							ErrorCode.UNKNOWN_IDENTITY_PROVIDER,
							"Identity provider does not belong to this realm: " + input.idpId()
					);
				}
				if (input.alias() != null && !input.alias().isBlank()
						&& !resolved.alias().equalsIgnoreCase(input.alias().trim())) {
					throw new ClientConnectionValidationException(
							ErrorCode.INVALID_INPUT,
							"Identity provider alias does not match idpId: " + input.alias()
					);
				}
			}
			else if (input.alias() != null && !input.alias().isBlank()) {
				resolved = byAlias.get(input.alias().trim().toLowerCase(Locale.ROOT));
				if (resolved == null) {
					throw new ClientConnectionValidationException(
							ErrorCode.UNKNOWN_IDENTITY_PROVIDER,
							"Identity provider does not belong to this realm: " + input.alias()
					);
				}
			}
			else {
				throw new ClientConnectionValidationException(
						ErrorCode.INVALID_INPUT,
						"Each identity provider entry must specify idpId or alias"
				);
			}
			if (overrides.put(resolved.id(), input.enabled()) != null) {
				throw new ClientConnectionValidationException(
						ErrorCode.INVALID_INPUT,
						"Duplicate identity provider entry: " + resolved.alias()
				);
			}
		}
		return overrides;
	}

	private static List<ClaimTemplateRule> toClaimTemplateRules(List<ClaimTemplateDto> dtos) {
		if (dtos == null || dtos.isEmpty()) {
			return List.of();
		}
		try {
			return dtos.stream().map(dto -> {
				if (dto == null) {
					throw new ClaimTemplateValidationException("Claim template rule must not be null");
				}
				return dto.toDomain();
			}).toList();
		}
		catch (IllegalArgumentException ex) {
			if (ex instanceof ClaimTemplateValidationException validationEx) {
				throw validationEx;
			}
			throw new ClaimTemplateValidationException(ex.getMessage(), ex);
		}
	}

	private OAuth2Client getClientByClientIdOrNotFound(Realm realm, String clientId) {
		return this.clientService.findByClientId(realm.id(), clientId)
				.orElseThrow(() -> new OAuth2ClientNotFoundException("OAuth2 client not found: " + clientId));
	}

}
