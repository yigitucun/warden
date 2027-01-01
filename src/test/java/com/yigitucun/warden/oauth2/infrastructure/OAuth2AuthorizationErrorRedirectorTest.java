package com.yigitucun.warden.oauth2.infrastructure;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class OAuth2AuthorizationErrorRedirectorTest {

	private static final String REGISTERED_HTTPS = "https://rp.acme.test/callback";
	private static final String REGISTERED_WITH_QUERY_AND_FRAGMENT = "https://rp.acme.test/callback?tenant=acme#done";
	private static final String REGISTERED_CUSTOM_SCHEME = "myapp://oauth/callback";

	private OAuth2ClientService clientService;
	private OAuth2AuthorizationErrorRedirector redirector;
	private Realm acmeRealm;
	private OAuth2Client enabledClient;

	@BeforeEach
	void setUp() {
		this.clientService = mock(OAuth2ClientService.class);
		this.redirector = new OAuth2AuthorizationErrorRedirector(this.clientService);
		Instant now = Instant.parse("2026-06-01T10:00:00Z");
		this.acmeRealm = new Realm(UUID.randomUUID(), "acme", "Acme Corp", true, now, now);
		this.enabledClient = OAuth2Client.create(
				this.acmeRealm.id(),
				"acme-web",
				null,
				"Acme Web",
				List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"),
				List.of(REGISTERED_HTTPS, REGISTERED_WITH_QUERY_AND_FRAGMENT, REGISTERED_CUSTOM_SCHEME),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				3600,
				now
		);
		when(this.clientService.findByClientId(this.acmeRealm.id(), "acme-web"))
				.thenReturn(Optional.of(this.enabledClient));
	}

	@Test
	void redirectsUsingServerRegisteredUriInstanceAndEncodesErrorParameters() throws Exception {
		String requestCopy = new String(REGISTERED_WITH_QUERY_AND_FRAGMENT);
		assertThat(OAuth2AuthorizationErrorRedirector.matchRegisteredRedirectUri(this.enabledClient, requestCopy))
				.isSameAs(REGISTERED_WITH_QUERY_AND_FRAGMENT);

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		request.setParameter("client_id", "acme-web");
		request.setParameter("redirect_uri", requestCopy);
		request.setParameter("state", "s 1&evil=true\r\nSet-Cookie: bad=1");
		MockHttpServletResponse response = new MockHttpServletResponse();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.redirector.sendError(request, response, "login_required", "Authentication required");
			return null;
		});

		assertThat(response.getStatus()).isEqualTo(302);
		assertThat(response.getRedirectedUrl()).isEqualTo(
				"https://rp.acme.test/callback?tenant=acme"
						+ "&error=login_required"
						+ "&error_description=Authentication%20required"
						+ "&state=s%201%26evil%3Dtrue%0D%0ASet-Cookie%3A%20bad%3D1"
						+ "#done"
		);
	}

	@Test
	void allowsRegisteredCustomNativeSchemeRedirect() throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		request.setParameter("client_id", "acme-web");
		request.setParameter("redirect_uri", REGISTERED_CUSTOM_SCHEME);
		request.setParameter("state", "native-state");
		MockHttpServletResponse response = new MockHttpServletResponse();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.redirector.sendError(request, response, "access_denied", null);
			return null;
		});

		assertThat(response.getStatus()).isEqualTo(302);
		assertThat(response.getRedirectedUrl()).isEqualTo("myapp://oauth/callback?error=access_denied&state=native-state");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"https://evil.attacker.test/steal",
			"https://rp.acme.test/callback/extra",
			"https://rp.acme.test@evil.test/callback",
			"https://user:pass@rp.acme.test/callback",
			"//evil.attacker.test/callback",
			"/\\evil.attacker.test/callback",
			"javascript:alert(1)",
			"data:text/html,<script>alert(1)</script>",
			"vbscript:msgbox(1)",
			"https://rp.acme.test/callback\r\nSet-Cookie: session=evil",
			"https://rp.acme.test\\evil.test/callback"
	})
	void rejectsUnregisteredOrMaliciousRedirectUriWithBadRequestJson(String maliciousUri) throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		request.setParameter("client_id", "acme-web");
		request.setParameter("redirect_uri", maliciousUri);
		request.setParameter("state", "st-1");
		MockHttpServletResponse response = new MockHttpServletResponse();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.redirector.sendError(request, response, "invalid_request", "Missing response_type");
			return null;
		});

		assertThat(response.getStatus()).isEqualTo(400);
		assertThat(response.getRedirectedUrl()).isNull();
		assertThat(response.getContentAsString()).contains("\"error\":\"invalid_request\"");
	}

	@Test
	void rejectsDuplicateRedirectUriOrDisabledClientOrMissingRealm() throws Exception {
		MockHttpServletRequest duplicateReq = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		duplicateReq.setParameter("client_id", "acme-web");
		duplicateReq.setParameter("redirect_uri", new String[]{REGISTERED_HTTPS, "https://evil.test/cb"});
		MockHttpServletResponse duplicateRes = new MockHttpServletResponse();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.redirector.sendError(duplicateReq, duplicateRes, "invalid_request", null);
			return null;
		});
		assertThat(duplicateRes.getStatus()).isEqualTo(400);
		assertThat(duplicateRes.getRedirectedUrl()).isNull();

		// Disabled client must never redirect
		OAuth2Client disabled = this.enabledClient.withEnabled(false, Instant.now());
		when(this.clientService.findByClientId(this.acmeRealm.id(), "disabled-web"))
				.thenReturn(Optional.of(disabled));
		MockHttpServletRequest disabledReq = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		disabledReq.setParameter("client_id", "disabled-web");
		disabledReq.setParameter("redirect_uri", REGISTERED_HTTPS);
		MockHttpServletResponse disabledRes = new MockHttpServletResponse();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.redirector.sendError(disabledReq, disabledRes, "invalid_request", null);
			return null;
		});
		assertThat(disabledRes.getStatus()).isEqualTo(400);
		assertThat(disabledRes.getRedirectedUrl()).isNull();

		// Cross-realm client lookup isolation
		Instant now = Instant.now();
		Realm otherRealm = new Realm(UUID.randomUUID(), "globex", "Globex", true, now, now);
		when(this.clientService.findByClientId(otherRealm.id(), "acme-web")).thenReturn(Optional.empty());
		MockHttpServletRequest crossRealmReq = new MockHttpServletRequest("GET", "/realms/globex/oauth2/authorize");
		crossRealmReq.setParameter("client_id", "acme-web");
		crossRealmReq.setParameter("redirect_uri", REGISTERED_HTTPS);
		MockHttpServletResponse crossRealmRes = new MockHttpServletResponse();

		RealmContext.callWith(otherRealm, () -> {
			this.redirector.sendError(crossRealmReq, crossRealmRes, "invalid_request", null);
			return null;
		});
		assertThat(crossRealmRes.getStatus()).isEqualTo(400);
		assertThat(crossRealmRes.getRedirectedUrl()).isNull();

		// Missing realm context
		MockHttpServletResponse noRealmRes = new MockHttpServletResponse();
		this.redirector.sendError(crossRealmReq, noRealmRes, "invalid_request", null);
		assertThat(noRealmRes.getStatus()).isEqualTo(400);
		assertThat(noRealmRes.getRedirectedUrl()).isNull();
	}

	@Test
	void rejectsForbiddenSchemesEvenIfPresentInCorruptedClientRecord() {
		Instant now = Instant.now();
		OAuth2Client corrupted = OAuth2Client.create(
				UUID.randomUUID(),
				"corrupted",
				null,
				"Corrupted",
				List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"),
				List.of("javascript:alert(1)", "//evil.test/cb", "https://user:pass@evil.test/cb"),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				3600,
				now
		);

		assertThat(OAuth2AuthorizationErrorRedirector.matchRegisteredRedirectUri(corrupted, "javascript:alert(1)")).isNull();
		assertThat(OAuth2AuthorizationErrorRedirector.matchRegisteredRedirectUri(corrupted, "//evil.test/cb")).isNull();
		assertThat(OAuth2AuthorizationErrorRedirector.matchRegisteredRedirectUri(corrupted, "https://user:pass@evil.test/cb")).isNull();
	}

}
