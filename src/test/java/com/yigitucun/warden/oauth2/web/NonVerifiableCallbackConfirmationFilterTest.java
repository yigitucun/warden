package com.yigitucun.warden.oauth2.web;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class NonVerifiableCallbackConfirmationFilterTest {

	private static final String LOOPBACK_REGISTERED = "http://localhost:3000/callback";
	private static final String CUSTOM_REGISTERED = "myapp://oauth/callback";
	private static final Instant FIXED_NOW = Instant.parse("2026-06-01T10:00:00Z");

	private OAuth2ClientService clientService;
	private NonVerifiableCallbackConfirmationFilter filter;
	private Realm acmeRealm;
	private OAuth2Client nativeClient;

	@BeforeEach
	void setUp() {
		this.clientService = mock(OAuth2ClientService.class);
		this.filter = new NonVerifiableCallbackConfirmationFilter(
				this.clientService, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));
		Realm base = new Realm(UUID.randomUUID(), "acme", "Acme Corp", true, FIXED_NOW, FIXED_NOW);
		this.acmeRealm = base.withSecurityPolicy(
				base.passwordMinLength(),
				base.passwordRequireUppercase(),
				base.passwordRequireLowercase(),
				base.passwordRequireDigit(),
				base.passwordRequireSpecial(),
				base.bruteForceEnabled(),
				base.maxLoginFailures(),
				base.lockoutDurationSeconds(),
				base.mfaRequired(),
				base.passkeysEnabled(),
				true,
				FIXED_NOW
		);
		this.nativeClient = OAuth2Client.create(
				this.acmeRealm.id(),
				"acme-desktop",
				null,
				"Acme Desktop",
				List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"),
				List.of(LOOPBACK_REGISTERED, CUSTOM_REGISTERED),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				3600,
				FIXED_NOW
		);
		when(this.clientService.findByClientId(this.acmeRealm.id(), "acme-desktop"))
				.thenReturn(Optional.of(this.nativeClient));

		WardenUserDetails principal = new WardenUserDetails(
				this.acmeRealm.id(), UUID.randomUUID(), "alice", null, true, List.of());
		SecurityContextHolder.getContext().setAuthentication(
				new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
	}

	@AfterEach
	void tearDown() {
		SecurityContextHolder.clearContext();
	}

	@Test
	void resolvesExactRegisteredUriInstanceAndReconstructsLoopbackEphemeralPort() {
		String exactCopy = new String(CUSTOM_REGISTERED);
		assertThat(NonVerifiableCallbackConfirmationFilter.resolveEffectiveRedirectUri(this.nativeClient, exactCopy))
				.isSameAs(CUSTOM_REGISTERED);

		assertThat(NonVerifiableCallbackConfirmationFilter.resolveEffectiveRedirectUri(
				this.nativeClient, "http://localhost:45678/callback"))
				.isEqualTo("http://localhost:45678/callback");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"https://evil.attacker.test/callback",
			"http://localhost@evil.attacker.test/callback",
			"http://user:pass@localhost:3000/callback",
			"http://localhost\\evil.attacker.test/callback",
			"http://localhost:3000/callback\r\nSet-Cookie: evil=1",
			"http://localhost:3000/callback#frag",
			"https://localhost:45678/callback",
			"http://127.0.0.1:45678/callback",
			"http://localhost:99999/callback",
			"javascript:alert(1)",
			"javascript://localhost/%0aalert(1)",
			"data:text/html,<script>alert(1)</script>",
			"//evil.attacker.test/callback",
			"evilapp://oauth/callback"
	})
	void rejectsUnregisteredOrSpoofedRedirectUris(String maliciousUri) {
		assertThat(NonVerifiableCallbackConfirmationFilter.resolveEffectiveRedirectUri(this.nativeClient, maliciousUri))
				.isNull();
	}

	@Test
	void promptNoneWithRegisteredLoopbackRedirectsSafelyWithEncodedState() throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		request.setParameter("client_id", "acme-desktop");
		request.setParameter("redirect_uri", "http://localhost:45678/callback");
		request.setParameter("prompt", "none");
		request.setParameter("state", "st 1\r\nInjected: yes");
		MockHttpServletResponse response = new MockHttpServletResponse();
		MockFilterChain chain = new MockFilterChain();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.filter.doFilter(request, response, chain);
			return null;
		});

		assertThat(response.getStatus()).isEqualTo(302);
		assertThat(response.getRedirectedUrl())
				.isEqualTo("http://localhost:45678/callback?error=interaction_required&state=st%201%0D%0AInjected%3A%20yes");
	}

	@Test
	void promptNoneWithUnregisteredOrDuplicateRedirectUriNeverRedirects() throws Exception {
		MockHttpServletRequest evilReq = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		evilReq.setParameter("client_id", "acme-desktop");
		evilReq.setParameter("redirect_uri", "https://evil.attacker.test/callback");
		evilReq.setParameter("prompt", "none");
		evilReq.setParameter("state", "st-evil");
		MockHttpServletResponse evilRes = new MockHttpServletResponse();
		MockFilterChain evilChain = new MockFilterChain();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.filter.doFilter(evilReq, evilRes, evilChain);
			return null;
		});

		assertThat(evilRes.getRedirectedUrl()).isNull();
		assertThat(evilChain.getRequest()).isNotNull();

		// Duplicate redirect_uri parameters must not bypass validation
		MockHttpServletRequest dupReq = new MockHttpServletRequest("GET", "/realms/acme/oauth2/authorize");
		dupReq.setParameter("client_id", "acme-desktop");
		dupReq.setParameter("redirect_uri", new String[]{LOOPBACK_REGISTERED, "https://evil.attacker.test/callback"});
		dupReq.setParameter("prompt", "none");
		MockHttpServletResponse dupRes = new MockHttpServletResponse();
		MockFilterChain dupChain = new MockFilterChain();

		RealmContext.callWith(this.acmeRealm, () -> {
			this.filter.doFilter(dupReq, dupRes, dupChain);
			return null;
		});

		assertThat(dupRes.getRedirectedUrl()).isNull();
		assertThat(dupChain.getRequest()).isNotNull();
	}

}
