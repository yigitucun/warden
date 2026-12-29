package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionService;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.util.StringUtils;

/**
 * Wraps Spring Authorization Server's {@link OidcLogoutAuthenticationProvider} so that
 * RP-Initiated Logout validates the ID token's {@code sid} claim against Warden's opaque
 * {@code user_sessions.oidc_sid} rather than SHA-256 of the raw Spring Session ID.
 */
final class WardenOidcLogoutAuthenticationProvider implements AuthenticationProvider {

	private static final SessionRegistry NOOP_SESSION_REGISTRY = new SessionRegistry() {
		@Override
		public List<Object> getAllPrincipals() {
			return List.of();
		}

		@Override
		public List<SessionInformation> getAllSessions(Object principal, boolean includeExpiredSessions) {
			return List.of();
		}

		@Override
		public SessionInformation getSessionInformation(String sessionId) {
			return null;
		}

		@Override
		public void refreshLastRequest(String sessionId) {
		}

		@Override
		public void registerNewSession(String sessionId, Object principal) {
		}

		@Override
		public void removeSessionInformation(String sessionId) {
		}
	};

	private final OidcLogoutAuthenticationProvider delegate;
	private final UserSessionService userSessionService;

	WardenOidcLogoutAuthenticationProvider(
			RegisteredClientRepository registeredClientRepository,
			OAuth2AuthorizationService authorizationService,
			UserSessionService userSessionService
	) {
		this.delegate = new OidcLogoutAuthenticationProvider(
				registeredClientRepository,
				authorizationService,
				NOOP_SESSION_REGISTRY
		);
		this.userSessionService = userSessionService;
	}

	@Override
	public Authentication authenticate(Authentication authentication) throws AuthenticationException {
		Authentication result = this.delegate.authenticate(authentication);
		if (result instanceof OidcLogoutAuthenticationToken logoutToken
				&& logoutToken.isPrincipalAuthenticated()
				&& StringUtils.hasText(logoutToken.getSessionId())) {
			validateSessionIdBinding(logoutToken);
		}
		return result;
	}

	private void validateSessionIdBinding(OidcLogoutAuthenticationToken logoutToken) {
		OidcIdToken idToken = logoutToken.getIdToken();
		if (idToken == null) {
			return;
		}
		String idTokenSid = idToken.getClaim("sid");
		if (!StringUtils.hasText(idTokenSid)) {
			return;
		}
		Optional<UUID> realmIdOpt = RealmContext.currentOptional().map(Realm::id);
		if (realmIdOpt.isEmpty()) {
			return;
		}
		Optional<String> activeOidcSid = this.userSessionService.findActiveOidcSid(
				realmIdOpt.get(), logoutToken.getSessionId());
		if (activeOidcSid.isPresent() && !activeOidcSid.get().equals(idTokenSid)) {
			OAuth2Error error = new OAuth2Error(
					"invalid_token",
					"OpenID Connect 1.0 Logout Request Parameter: sid",
					"https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ValidationAndErrorHandling"
			);
			throw new OAuth2AuthenticationException(error);
		}
	}

	@Override
	public boolean supports(Class<?> authentication) {
		return this.delegate.supports(authentication);
	}

}
