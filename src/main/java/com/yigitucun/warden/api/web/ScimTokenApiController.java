package com.yigitucun.warden.api.web;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.api.web.dto.ScimTokenApiDtos.CreateScimTokenRequest;
import com.yigitucun.warden.api.web.dto.ScimTokenApiDtos.ScimTokenCreatedResponse;
import com.yigitucun.warden.api.web.dto.ScimTokenApiDtos.ScimTokenResponse;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimTokenCreated;
import com.yigitucun.warden.scim.application.ScimTokenNotFoundException;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimToken;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/scim/tokens", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "SCIM Provisioning", description = "Manage SCIM 2.0 bearer tokens for automated user and group provisioning.")
public class ScimTokenApiController {

	private static final int MAX_EXPIRES_IN_DAYS = 3650;

	private final RealmService realmService;
	private final ScimTokenService scimTokenService;
	private final OrganizationService organizationService;

	public ScimTokenApiController(
			RealmService realmService,
			ScimTokenService scimTokenService,
			OrganizationService organizationService
	) {
		this.realmService = realmService;
		this.scimTokenService = scimTokenService;
		this.organizationService = organizationService;
	}

	@GetMapping
	@Operation(
			summary = "List SCIM bearer tokens",
			description = "Returns SCIM 2.0 bearer token metadata for the realm (optionally filtered by organizationId). Never exposes raw bearer tokens or hashes."
	)
	public List<ScimTokenResponse> list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "organizationId", required = false) UUID organizationId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Instant now = Instant.now();
		if (organizationId != null) {
			Organization org = this.organizationService.getById(realm.id(), organizationId);
			String orgName = resolveOrganizationDisplayName(org);
			return this.scimTokenService.listByRealmAndOrganization(realm.id(), org.id()).stream()
					.map(token -> ScimTokenResponse.from(token, orgName, now))
					.toList();
		}
		Map<UUID, String> orgNames = resolveOrganizationNamesByRealm(realm.id());
		return this.scimTokenService.listByRealm(realm.id()).stream()
				.map(token -> ScimTokenResponse.from(
						token,
						token.organizationId() != null ? orgNames.get(token.organizationId()) : null,
						now
				))
				.toList();
	}

	@GetMapping("/{tokenId}")
	@Operation(
			summary = "Get SCIM bearer token by ID",
			description = "Returns metadata for a single SCIM 2.0 bearer token within the realm without exposing raw token material or hashes."
	)
	public ScimTokenResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("tokenId") UUID tokenId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		ScimToken token = this.scimTokenService.findById(realm.id(), tokenId)
				.orElseThrow(() -> new ScimTokenNotFoundException("SCIM token not found: " + tokenId));
		String orgName = resolveOrganizationDisplayName(realm.id(), token.organizationId());
		return ScimTokenResponse.from(token, orgName, Instant.now());
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	@Operation(
			summary = "Create SCIM bearer token",
			description = "Creates a realm-wide or organization-scoped SCIM 2.0 bearer token and returns the raw wscim_ token value once."
	)
	public ResponseEntity<ScimTokenCreatedResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateScimTokenRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Instant now = Instant.now();
		Instant expiresAt = resolveExpiresAt(body.expiresAt(), body.expiresInDays(), now);
		String actor = resolveActorName(authentication);

		ScimTokenCreated created = this.scimTokenService.createToken(
				realm.id(),
				body.organizationId(),
				body.name(),
				expiresAt,
				null,
				actor,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);

		String orgName = resolveOrganizationDisplayName(realm.id(), created.token().organizationId());
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/scim/tokens/" + created.token().id());
		return ResponseEntity.created(location)
				.body(ScimTokenCreatedResponse.from(created.token(), orgName, created.rawToken(), now));
	}

	@DeleteMapping("/{tokenId}")
	@Transactional
	@Operation(
			summary = "Revoke or permanently delete SCIM bearer token",
			description = "Idempotently revokes a SCIM 2.0 bearer token within the realm by default (permanent=false). "
					+ "When permanent=true, permanently deletes a REVOKED or EXPIRED token record and writes a SCIM_TOKEN_DELETED audit event; "
					+ "returns 409 Conflict if the token is still ACTIVE."
	)
	public ResponseEntity<Void> revoke(
			@PathVariable("realm") String realmSlug,
			@PathVariable("tokenId") UUID tokenId,
			@Parameter(description = "When true, permanently deletes a REVOKED or EXPIRED token instead of revoking it (409 Conflict if ACTIVE).")
			@RequestParam(name = "permanent", defaultValue = "false") boolean permanent,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		String actor = resolveActorName(authentication);
		if (permanent) {
			this.scimTokenService.deleteToken(
					realm.id(),
					tokenId,
					null,
					actor,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			return ResponseEntity.noContent().build();
		}
		this.scimTokenService.findById(realm.id(), tokenId)
				.orElseThrow(() -> new ScimTokenNotFoundException("SCIM token not found: " + tokenId));
		this.scimTokenService.revokeToken(
				realm.id(),
				tokenId,
				null,
				actor,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		return ResponseEntity.noContent().build();
	}

	private Map<UUID, String> resolveOrganizationNamesByRealm(UUID realmId) {
		Map<UUID, String> names = new HashMap<>();
		for (Organization org : this.organizationService.findAllByRealm(realmId)) {
			names.put(org.id(), resolveOrganizationDisplayName(org));
		}
		return names;
	}

	private @Nullable String resolveOrganizationDisplayName(UUID realmId, @Nullable UUID organizationId) {
		if (organizationId == null) {
			return null;
		}
		return this.organizationService.findById(realmId, organizationId)
				.map(ScimTokenApiController::resolveOrganizationDisplayName)
				.orElse(null);
	}

	private static String resolveOrganizationDisplayName(Organization org) {
		return (org.displayName() != null && !org.displayName().isBlank())
				? org.displayName()
				: org.name();
	}

	private static @Nullable Instant resolveExpiresAt(
			@Nullable Instant expiresAt,
			@Nullable Integer expiresInDays,
			Instant now
	) {
		if (expiresAt != null && expiresInDays != null) {
			throw new IllegalArgumentException("Specify either expiresAt or expiresInDays, not both");
		}
		if (expiresInDays != null) {
			if (expiresInDays < 1 || expiresInDays > MAX_EXPIRES_IN_DAYS) {
				throw new IllegalArgumentException("expiresInDays must be between 1 and " + MAX_EXPIRES_IN_DAYS);
			}
			return now.plus(Duration.ofDays(expiresInDays));
		}
		return expiresAt;
	}

	private static @Nullable String resolveActorName(@Nullable Authentication authentication) {
		return AdminApiPrincipal.from(authentication)
				.map(AdminApiPrincipal::auditActor)
				.orElseGet(() -> authentication != null ? authentication.getName() : null);
	}

}
