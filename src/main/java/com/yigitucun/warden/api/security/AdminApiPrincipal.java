package com.yigitucun.warden.api.security;

import java.util.Optional;

import com.yigitucun.warden.oauth2.infrastructure.AuthorizationServerConfiguration;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * Authenticated M2M service-account identity derived from a validated Warden JWT.
 */
public record AdminApiPrincipal(
		String clientId,
		String issuerRealmSlug,
		boolean masterRealm
) {

	public static final String AUDIT_ACTOR_PREFIX = "client:";

	public boolean canAccessRealm(String targetRealmSlug) {
		if (targetRealmSlug == null || targetRealmSlug.isBlank()) {
			return false;
		}
		return this.masterRealm || this.issuerRealmSlug.equals(targetRealmSlug);
	}

	/**
	 * Deterministic actor identifier stored in {@code audit_logs.actor_username} for M2M API calls.
	 * Format: {@code client:<issuerRealmSlug>:<clientId>}.
	 */
	public String auditActor() {
		return AUDIT_ACTOR_PREFIX + this.issuerRealmSlug + ":" + this.clientId;
	}

	public static Optional<AdminApiPrincipal> from(Authentication authentication) {
		if (!(authentication instanceof JwtAuthenticationToken jwtAuth) || !jwtAuth.isAuthenticated()) {
			return Optional.empty();
		}
		Jwt jwt = jwtAuth.getToken();
		String issuer = jwt.getIssuer() != null ? jwt.getIssuer().toString() : jwt.getClaimAsString("iss");
		Optional<String> realmSlug = AdminApiIssuerParser.extractRealmSlug(issuer);
		if (realmSlug.isEmpty()) {
			return Optional.empty();
		}
		String clientId = jwt.getClaimAsString(AuthorizationServerConfiguration.CLIENT_ID_CLAIM);
		if (clientId == null || clientId.isBlank()) {
			clientId = jwt.getSubject();
		}
		if (clientId == null || clientId.isBlank()) {
			return Optional.empty();
		}
		String slug = realmSlug.get();
		return Optional.of(new AdminApiPrincipal(clientId, slug, Realm.MASTER_NAME.equals(slug)));
	}

}
