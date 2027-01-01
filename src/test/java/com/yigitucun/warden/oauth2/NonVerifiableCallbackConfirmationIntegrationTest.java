package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class NonVerifiableCallbackConfirmationIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private OAuth2Client nativeClient;

	@BeforeEach
	void setUp() {
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		User alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), alice.id(), USER_PASSWORD);

		this.nativeClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-desktop",
				new OAuth2ClientSettings(
						"Acme Desktop App",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(
								"http://localhost:3000/callback",
								"myapp://oauth/callback",
								"https://app.acme.test/callback"
						),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						false,
						900,
						2_592_000,
						OAuth2ApplicationType.NATIVE,
						true,
						"Desktop app with loopback and custom scheme",
						List.of(),
						null,
						null,
						null,
						null,
						null
				)
		).client();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(c -> this.clientService.delete(realm.id(), c.id()));
				this.userService.findAllByRealm(realm.id()).forEach(u -> {
					this.credentialService.deleteAllForUser(realm.id(), u.id());
					this.userService.delete(realm.id(), u.id());
				});
				this.realmService.delete(realm.id());
			}
		}
	}

	@Test
	void thirdPartyClientAlwaysRequiresConsent() {
		OAuth2Client thirdParty = this.clientService.create(
				this.acmeRealm.id(),
				"third-party-app",
				new OAuth2ClientSettings(
						"Partner App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://partner.example.com/cb"),
						List.of(),
						List.of("openid"),
						true,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.REGULAR_WEB,
						false,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null
				)
		).client();

		assertThat(thirdParty.firstParty()).isFalse();
		assertThat(thirdParty.requireConsent()).isTrue();
	}

	@Test
	void disabledPolicyRedirectsDirectlyAndEnabledPolicyPromptsForLocalhostAndCustomScheme() throws Exception {
		Cookie session = login("acme", "alice", USER_PASSWORD);
		String challenge = s256Challenge("callback-confirm-verifier-01234567890123456789");

		// 1. Default realm policy is false -> direct redirect with authorization code
		MvcResult directResult = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "http://localhost:3000/callback")
						.queryParam("scope", "openid")
						.queryParam("state", "s-direct")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(directResult.getResponse().getHeader(HttpHeaders.LOCATION))
				.startsWith("http://localhost:3000/callback?code=");

		// 2. Enable policy at realm level
		this.realmService.updateSecurityPolicy(
				this.acmeRealm.id(),
				this.acmeRealm.passwordMinLength(),
				this.acmeRealm.passwordRequireUppercase(),
				this.acmeRealm.passwordRequireLowercase(),
				this.acmeRealm.passwordRequireDigit(),
				this.acmeRealm.passwordRequireSpecial(),
				this.acmeRealm.bruteForceEnabled(),
				this.acmeRealm.maxLoginFailures(),
				this.acmeRealm.lockoutDurationSeconds(),
				this.acmeRealm.mfaRequired(),
				this.acmeRealm.passkeysEnabled(),
				true
		);

		// 3. Verifiable HTTPS callback skips confirmation screen
		MvcResult httpsResult = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "https://app.acme.test/callback")
						.queryParam("scope", "openid")
						.queryParam("state", "s-https")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(httpsResult.getResponse().getHeader(HttpHeaders.LOCATION))
				.startsWith("https://app.acme.test/callback?code=");

		// 4. Custom scheme myapp:// triggers confirmation screen -> Cancel yields access_denied
		MvcResult confirmRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "myapp://oauth/callback")
						.queryParam("scope", "openid")
						.queryParam("state", "s-deny")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		URI confirmUri = URI.create(confirmRedirect.getResponse().getHeader(HttpHeaders.LOCATION));
		assertThat(confirmUri.getPath()).isEqualTo("/realms/acme/oauth2/callback-confirmation");
		String token = UriComponentsBuilder.fromUri(confirmUri).build().getQueryParams().getFirst("token");
		assertThat(token).isNotBlank();

		MvcResult pageResult = this.mockMvc.perform(get(confirmUri).cookie(session))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Desktop App")))
				.andExpect(content().string(containsString("NATIVE")))
				.andExpect(content().string(containsString("myapp://oauth/callback")))
				.andReturn();
		String html = pageResult.getResponse().getContentAsString();
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();

		MvcResult cancelResult = this.mockMvc.perform(post("/realms/acme/oauth2/callback-confirmation")
						.cookie(session)
						.with(csrf())
						.param("token", token)
						.param("decision", "deny"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(cancelResult.getResponse().getHeader(HttpHeaders.LOCATION))
				.isEqualTo("myapp://oauth/callback?error=access_denied&state=s-deny");

		// 5. Localhost triggers confirmation screen -> Continue issues code
		MvcResult localhostConfirm = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "http://localhost:3000/callback")
						.queryParam("scope", "openid")
						.queryParam("state", "s-ok")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		URI localhostConfirmUri = URI.create(localhostConfirm.getResponse().getHeader(HttpHeaders.LOCATION));
		assertThat(localhostConfirmUri.getPath()).isEqualTo("/realms/acme/oauth2/callback-confirmation");
		String okToken = UriComponentsBuilder.fromUri(localhostConfirmUri).build().getQueryParams().getFirst("token");

		MvcResult approvePost = this.mockMvc.perform(post("/realms/acme/oauth2/callback-confirmation")
						.cookie(session)
						.with(csrf())
						.param("token", okToken)
						.param("decision", "approve"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String resumeUrl = approvePost.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(resumeUrl).startsWith("/realms/acme/oauth2/authorize?");

		MvcResult codeResult = this.mockMvc.perform(get(resumeUrl).cookie(session))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(codeResult.getResponse().getHeader(HttpHeaders.LOCATION))
				.startsWith("http://localhost:3000/callback?code=");

		// 6. Client override false bypasses realm policy
		this.clientService.update(
				this.acmeRealm.id(),
				this.nativeClient.id(),
				new OAuth2ClientSettings(
						this.nativeClient.clientName(),
						this.nativeClient.authenticationMethods(),
						this.nativeClient.grantTypes(),
						this.nativeClient.redirectUris(),
						this.nativeClient.postLogoutRedirectUris(),
						this.nativeClient.scopes(),
						this.nativeClient.requirePkce(),
						this.nativeClient.requireConsent(),
						this.nativeClient.includeGroupsClaim(),
						this.nativeClient.accessTokenTtlSeconds(),
						this.nativeClient.refreshTokenTtlSeconds(),
						this.nativeClient.applicationType(),
						this.nativeClient.firstParty(),
						this.nativeClient.description(),
						this.nativeClient.allowedWebOrigins(),
						this.nativeClient.applicationLoginUri(),
						Boolean.FALSE,
						null,
						null,
						null
				)
		);

		MvcResult skippedResult = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "myapp://oauth/callback")
						.queryParam("scope", "openid")
						.queryParam("state", "s-skip")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(skippedResult.getResponse().getHeader(HttpHeaders.LOCATION))
				.startsWith("myapp://oauth/callback?code=");
	}

	@Test
	void promptNoneOnNonVerifiableCallbackBlocksOpenRedirectAndRedirectsOnlyToValidatedLoopbackUri() throws Exception {
		this.realmService.updateSecurityPolicy(
				this.acmeRealm.id(),
				this.acmeRealm.passwordMinLength(),
				this.acmeRealm.passwordRequireUppercase(),
				this.acmeRealm.passwordRequireLowercase(),
				this.acmeRealm.passwordRequireDigit(),
				this.acmeRealm.passwordRequireSpecial(),
				this.acmeRealm.bruteForceEnabled(),
				this.acmeRealm.maxLoginFailures(),
				this.acmeRealm.lockoutDurationSeconds(),
				this.acmeRealm.mfaRequired(),
				this.acmeRealm.passkeysEnabled(),
				true
		);

		Cookie session = login("acme", "alice", USER_PASSWORD);
		String challenge = s256Challenge("prompt-none-callback-verifier-01234567890123456789");

		// 1. Registered loopback URI with ephemeral port -> 302 interaction_required
		MvcResult validLoopback = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "http://localhost:45678/callback")
						.queryParam("scope", "openid")
						.queryParam("prompt", "none")
						.queryParam("state", "st loop")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(validLoopback.getResponse().getHeader(HttpHeaders.LOCATION))
				.isEqualTo("http://localhost:45678/callback?error=interaction_required&state=st%20loop");

		// 2. Spoofed userinfo / unregistered host MUST NEVER redirect (returns 400)
		MvcResult spoofedUserInfo = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "http://localhost@evil.attacker.test/callback")
						.queryParam("scope", "openid")
						.queryParam("prompt", "none")
						.queryParam("state", "st-evil")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().isBadRequest())
				.andReturn();
		assertThat(spoofedUserInfo.getResponse().getHeader(HttpHeaders.LOCATION)).isNull();

		// 3. Duplicate redirect_uri parameter MUST NEVER redirect (returns 400)
		MvcResult duplicateRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(session)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-desktop")
						.queryParam("redirect_uri", "http://localhost:3000/callback", "https://evil.attacker.test/steal")
						.queryParam("scope", "openid")
						.queryParam("prompt", "none")
						.queryParam("state", "st-dup")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().isBadRequest())
				.andReturn();
		assertThat(duplicateRedirect.getResponse().getHeader(HttpHeaders.LOCATION)).isNull();
	}

	private Cookie login(String realmSlug, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = result.getResponse().getCookie("SESSION");
		assertThat(session).isNotNull();
		return session;
	}

	private static String s256Challenge(String verifier) throws Exception {
		MessageDigest md = MessageDigest.getInstance("SHA-256");
		return Base64.getUrlEncoder().withoutPadding().encodeToString(md.digest(verifier.getBytes(StandardCharsets.US_ASCII)));
	}

}
