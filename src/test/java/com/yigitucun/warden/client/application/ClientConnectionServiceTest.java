package com.yigitucun.warden.client.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.client.application.ClientConnectionValidationException.ErrorCode;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientConnection;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientConnectionRepository;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ClientConnectionServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-25T16:00:00Z");

	private OAuth2ClientConnectionRepository connectionRepository;
	private OAuth2ClientService clientService;
	private IdentityProviderService identityProviderService;
	private RealmService realmService;
	private ClientConnectionService service;

	private Realm realm;
	private OAuth2Client client;
	private IdentityProvider googleEnabled;
	private IdentityProvider githubDisabled;

	@BeforeEach
	void setUp() {
		this.connectionRepository = mock(OAuth2ClientConnectionRepository.class);
		this.clientService = mock(OAuth2ClientService.class);
		this.identityProviderService = mock(IdentityProviderService.class);
		this.realmService = mock(RealmService.class);
		this.service = new ClientConnectionService(
				this.connectionRepository,
				this.clientService,
				this.identityProviderService,
				this.realmService,
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);

		UUID realmId = UUID.randomUUID();
		this.realm = new Realm(realmId, "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		this.client = new OAuth2Client(
				UUID.randomUUID(),
				realmId,
				"web-app",
				null,
				"Web App",
				List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://app.acme.test/cb"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				900,
				3600,
				true,
				FIXED_NOW,
				FIXED_NOW
		);
		this.googleEnabled = new IdentityProvider(
				UUID.randomUUID(), realmId, IdentityProviderType.GOOGLE,
				"google", "Google", true, "cid", "enc", "openid email", true, FIXED_NOW, FIXED_NOW);
		this.githubDisabled = new IdentityProvider(
				UUID.randomUUID(), realmId, IdentityProviderType.GITHUB,
				"github", "GitHub", false, "cid2", "enc2", "user:email", true, FIXED_NOW, FIXED_NOW);

		when(this.realmService.getById(realmId)).thenReturn(this.realm);
		when(this.clientService.findByClientId(realmId, "web-app")).thenReturn(Optional.of(this.client));
		when(this.clientService.getById(realmId, this.client.id())).thenReturn(this.client);
		when(this.identityProviderService.findEnabledByRealm(realmId)).thenReturn(List.of(this.googleEnabled));
		when(this.identityProviderService.findAllByRealm(realmId))
				.thenReturn(List.of(this.googleEnabled, this.githubDisabled));
	}

	@Test
	void directLoginWithoutClientIdUsesRealmDefaultsAndSkipsClientOverrides() {
		EffectiveClientConnections effective = this.service.resolveEffectivePolicy(this.realm, null);

		assertThat(effective.passwordAllowed()).isTrue();
		assertThat(effective.passkeyAllowed()).isTrue();
		assertThat(effective.allowedIdentityProviders()).containsExactly(this.googleEnabled);
		verifyNoInteractions(this.connectionRepository);
	}

	@Test
	void unknownOrDisabledClientFallsBackSafelyToRealmDefaults() {
		when(this.clientService.findByClientId(this.realm.id(), "ghost")).thenReturn(Optional.empty());
		EffectiveClientConnections unknown = this.service.resolveEffectivePolicy(this.realm, "ghost");
		assertThat(unknown.passwordAllowed()).isTrue();
		assertThat(unknown.passkeyAllowed()).isTrue();
		assertThat(unknown.allowedIdentityProviders()).containsExactly(this.googleEnabled);

		OAuth2Client disabled = this.client.withEnabled(false, FIXED_NOW);
		when(this.clientService.findByClientId(this.realm.id(), "disabled-app")).thenReturn(Optional.of(disabled));
		EffectiveClientConnections disabledPolicy = this.service.resolveEffectivePolicy(this.realm, "disabled-app");
		assertThat(disabledPolicy.passwordAllowed()).isTrue();
		assertThat(disabledPolicy.passkeyAllowed()).isTrue();
		assertThat(disabledPolicy.allowedIdentityProviders()).containsExactly(this.googleEnabled);
	}

	@Test
	void missingRowsDefaultToAllowedAndRealmDisabledCannotBeOverridden() {
		when(this.connectionRepository.findAllByRealmIdAndRegisteredClientId(this.realm.id(), this.client.id()))
				.thenReturn(List.of(
						new OAuth2ClientConnection(
								UUID.randomUUID(), this.realm.id(), this.client.id(),
								ClientConnectionType.IDP, this.githubDisabled.id(), true, FIXED_NOW)
				));

		Realm passkeysOffRealm = this.realm.withPasskeysEnabled(false, FIXED_NOW);
		EffectiveClientConnections effective = this.service.resolveEffectivePolicy(passkeysOffRealm, "web-app");

		assertThat(effective.passwordAllowed()).isTrue();
		assertThat(effective.passkeyAllowed()).isFalse();
		assertThat(effective.allowedIdentityProviders()).containsExactly(this.googleEnabled);
		assertThat(effective.isIdentityProviderAllowed(this.githubDisabled.id())).isFalse();
	}

	@Test
	void updateRejectsZeroEffectiveConnectionsAndCrossRealmIdp() {
		when(this.connectionRepository.findAllByRealmIdAndRegisteredClientId(this.realm.id(), this.client.id()))
				.thenReturn(List.of());

		assertThatThrownBy(() -> this.service.updateConnections(
				this.realm.id(),
				this.client.id(),
				false,
				false,
				Map.of(this.googleEnabled.id(), false, this.githubDisabled.id(), true),
				true
		))
				.isInstanceOf(ClientConnectionValidationException.class)
				.extracting(ex -> ((ClientConnectionValidationException) ex).getErrorCode())
				.isEqualTo(ErrorCode.ZERO_EFFECTIVE_CONNECTIONS);

		UUID foreignIdpId = UUID.randomUUID();
		Map<UUID, Boolean> foreignOverride = new LinkedHashMap<>();
		foreignOverride.put(foreignIdpId, false);
		assertThatThrownBy(() -> this.service.updateConnections(
				this.realm.id(),
				this.client.id(),
				true,
				true,
				foreignOverride,
				false
		))
				.isInstanceOf(ClientConnectionValidationException.class)
				.extracting(ex -> ((ClientConnectionValidationException) ex).getErrorCode())
				.isEqualTo(ErrorCode.UNKNOWN_IDENTITY_PROVIDER);
	}

	@Test
	void clientKeyResolverPendingOAuth2ClientIdEnforcesSavedRequestPathAndRealm() {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/realms/acme/login");
		request.setParameter("client_id", "spoofed-client");
		assertThat(ClientKeyResolver.resolvePendingOAuth2ClientId(request, "acme")).isNull();
		assertThat(request.getSession(false)).isNull();

		// SavedRequest targeting non-OAuth2 path must return null
		MockHttpSession session = new MockHttpSession();
		request.setSession(session);
		session.setAttribute("SPRING_SECURITY_SAVED_REQUEST", savedRequest("/realms/acme/account?client_id=web-app", "web-app"));
		assertThat(ClientKeyResolver.resolvePendingOAuth2ClientId(request, "acme")).isNull();

		// SavedRequest targeting different realm authorize endpoint must return null
		session.setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedRequest("/realms/other/oauth2/authorize?client_id=web-app", "web-app"));
		assertThat(ClientKeyResolver.resolvePendingOAuth2ClientId(request, "acme")).isNull();

		// Matching realm OAuth2 authorize endpoint returns client_id
		session.setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedRequest("/realms/acme/oauth2/authorize?response_type=code&client_id=web-app", "web-app"));
		assertThat(ClientKeyResolver.resolvePendingOAuth2ClientId(request, "acme")).isEqualTo("web-app");

		// Context path stripping works
		request.setContextPath("/auth");
		session.setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedRequest("/auth/realms/acme/oauth2/authorize?response_type=code&client_id=web-app", "web-app"));
		assertThat(ClientKeyResolver.resolvePendingOAuth2ClientId(request, "acme")).isEqualTo("web-app");
	}

	private static DefaultSavedRequest savedRequest(String requestUriAndQuery, String clientId) {
		int queryIdx = requestUriAndQuery.indexOf('?');
		String uri = queryIdx >= 0 ? requestUriAndQuery.substring(0, queryIdx) : requestUriAndQuery;
		String query = queryIdx >= 0 ? requestUriAndQuery.substring(queryIdx + 1) : null;
		MockHttpServletRequest inner = new MockHttpServletRequest("GET", uri);
		inner.setQueryString(query);
		if (clientId != null) {
			inner.setParameter("client_id", clientId);
		}
		return new DefaultSavedRequest(inner);
	}

}
