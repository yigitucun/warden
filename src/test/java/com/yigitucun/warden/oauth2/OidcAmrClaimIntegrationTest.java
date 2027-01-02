package com.yigitucun.warden.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.mfa.application.TotpService;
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
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OidcAmrClaimIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://client.example/callback";
	private static final String USER_AGENT = "WardenAmrTest/1.0";
	private static final Pattern BASE32_SECRET_PATTERN =
			Pattern.compile("data-copy-value=\"([A-Z2-7]{32})\"");
	private static final Pattern RECOVERY_CODE_PATTERN =
			Pattern.compile("<code class=\"font-mono text-xs text-foreground select-all\">([A-Z2-9]{4}-[A-Z2-9]{4})</code>");
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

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
	private TotpService totpService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private User alice;

	@BeforeEach
	void setUp() {
		this.acmeRealm = this.realmService.create("amr-acme", "AMR Acme Corp");
		this.acmeRealm = this.realmService.updateMfaSettings(
				this.acmeRealm.id(), true, true, false, true, 30, this.acmeRealm.mfaPolicy());
		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@amr.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), PASSWORD);

		this.clientService.create(
				this.acmeRealm.id(),
				"amr-web",
				new OAuth2ClientSettings(
						"AMR Web",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						3600
				)
		);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorization_consents").update();
		this.jdbcClient.sql("DELETE FROM user_trusted_devices").update();
		this.jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		this.jdbcClient.sql("DELETE FROM user_totp_credentials").update();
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
	void emitsRfc8176AmrClaimOnIdTokensOnlyAcrossPasswordTotpRecoveryCodeAndTrustedDeviceFlows() throws Exception {
		// 1. OIDC Discovery publishes "amr" in claims_supported
		this.mockMvc.perform(get("/realms/amr-acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.claims_supported", hasItem("amr")));

		// 2. Password login -> ID token amr: ["pwd"], Access token omits amr
		Cookie pwdSession = this.mockMvc.perform(post("/realms/amr-acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn()
				.getResponse()
				.getCookie("SESSION");
		assertThat(pwdSession).isNotNull();

		JsonNode pwdTokens = performPkceFlow(pwdSession);
		JWTClaimsSet pwdId = SignedJWT.parse(pwdTokens.get("id_token").asString()).getJWTClaimsSet();
		JWTClaimsSet pwdAt = SignedJWT.parse(pwdTokens.get("access_token").asString()).getJWTClaimsSet();
		assertThat(pwdId.getStringListClaim("amr")).containsExactly("pwd");
		assertThat(pwdAt.getClaims()).doesNotContainKey("amr");

		// Enroll TOTP MFA and capture recovery codes
		String setupHtml = this.mockMvc.perform(post("/realms/amr-acme/account/mfa/setup")
						.cookie(pwdSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();
		String secret = extractBase32Secret(setupHtml);
		MvcResult confirmRes = this.mockMvc.perform(post("/realms/amr-acme/account/mfa/confirm")
						.cookie(pwdSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", this.totpService.generateCurrentCode(secret, Instant.now())))
				.andExpect(status().isOk())
				.andReturn();
		Matcher recoveryMatcher = RECOVERY_CODE_PATTERN.matcher(confirmRes.getResponse().getContentAsString());
		assertThat(recoveryMatcher.find()).isTrue();
		String firstRecoveryCode = recoveryMatcher.group(1);

		// Sign out so next login goes through MFA
		this.mockMvc.perform(post("/realms/amr-acme/logout").cookie(pwdSession).with(csrf()))
				.andExpect(status().is3xxRedirection());

		// 3. Password + TOTP MFA (and issue trusted device cookie for step 5)
		this.jdbcClient.sql("UPDATE user_totp_credentials SET last_used_time_step = last_used_time_step - 1 WHERE user_id = :id")
				.param("id", this.alice.id())
				.update();
		Cookie pendingTotp = this.mockMvc.perform(post("/realms/amr-acme/login")
						.with(csrf())
						.header("User-Agent", USER_AGENT)
						.param("username", "alice")
						.param("password", PASSWORD))
				.andExpect(redirectedUrl("/realms/amr-acme/login/mfa"))
				.andReturn()
				.getResponse()
				.getCookie("SESSION");
		MvcResult totpSuccess = this.mockMvc.perform(post("/realms/amr-acme/login/mfa")
						.cookie(pendingTotp)
						.with(csrf())
						.header("User-Agent", USER_AGENT)
						.param("factor", "totp")
						.param("code", this.totpService.generateCurrentCode(secret, Instant.now()))
						.param("trustDevice", "true"))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie totpSession = totpSuccess.getResponse().getCookie("SESSION");
		assertThat(totpSession).isNotNull();
		Cookie trustedDeviceCookie = extractCookie(totpSuccess, "warden_td_amr-acme");
		assertThat(trustedDeviceCookie).isNotNull();

		JsonNode totpTokens = performPkceFlow(totpSession);
		JWTClaimsSet totpId = SignedJWT.parse(totpTokens.get("id_token").asString()).getJWTClaimsSet();
		JWTClaimsSet totpAt = SignedJWT.parse(totpTokens.get("access_token").asString()).getJWTClaimsSet();
		assertThat(totpId.getStringListClaim("amr")).containsExactly("pwd", "otp", "mfa");
		assertThat(totpAt.getClaims()).doesNotContainKey("amr");

		this.mockMvc.perform(post("/realms/amr-acme/logout").cookie(totpSession).with(csrf()))
				.andExpect(status().is3xxRedirection());

		// 4. Password + Recovery Code -> ID token amr: ["pwd", "kba", "mfa"]
		Cookie pendingRecovery = this.mockMvc.perform(post("/realms/amr-acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", PASSWORD))
				.andExpect(redirectedUrl("/realms/amr-acme/login/mfa"))
				.andReturn()
				.getResponse()
				.getCookie("SESSION");
		Cookie recoverySession = this.mockMvc.perform(post("/realms/amr-acme/login/mfa")
						.cookie(pendingRecovery)
						.with(csrf())
						.param("code", firstRecoveryCode))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn()
				.getResponse()
				.getCookie("SESSION");
		assertThat(recoverySession).isNotNull();

		JsonNode recoveryTokens = performPkceFlow(recoverySession);
		JWTClaimsSet recoveryId = SignedJWT.parse(recoveryTokens.get("id_token").asString()).getJWTClaimsSet();
		JWTClaimsSet recoveryAt = SignedJWT.parse(recoveryTokens.get("access_token").asString()).getJWTClaimsSet();
		assertThat(recoveryId.getStringListClaim("amr")).containsExactly("pwd", "kba", "mfa");
		assertThat(recoveryAt.getClaims()).doesNotContainKey("amr");

		this.mockMvc.perform(post("/realms/amr-acme/logout").cookie(recoverySession).with(csrf()))
				.andExpect(status().is3xxRedirection());

		// 5. Password + Trusted Device bypass -> ID token amr: ["pwd"] (no "mfa")
		Cookie bypassSession = this.mockMvc.perform(post("/realms/amr-acme/login")
						.with(csrf())
						.cookie(trustedDeviceCookie)
						.header("User-Agent", USER_AGENT)
						.param("username", "alice")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn()
				.getResponse()
				.getCookie("SESSION");
		assertThat(bypassSession).isNotNull();

		JsonNode bypassTokens = performPkceFlow(bypassSession);
		JWTClaimsSet bypassId = SignedJWT.parse(bypassTokens.get("id_token").asString()).getJWTClaimsSet();
		JWTClaimsSet bypassAt = SignedJWT.parse(bypassTokens.get("access_token").asString()).getJWTClaimsSet();
		assertThat(bypassId.getStringListClaim("amr")).containsExactly("pwd");
		assertThat(bypassAt.getClaims()).doesNotContainKey("amr");
	}

	private JsonNode performPkceFlow(Cookie session) throws Exception {
		String verifier = "amr-claims-verifier-" + UUID.randomUUID() + "-padding-123456";
		String challenge = s256Challenge(verifier);
		MvcResult authRes = this.mockMvc.perform(get("/realms/amr-acme/oauth2/authorize")
						.cookie(session)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "amr-web")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile")
						.queryParam("state", "st-" + UUID.randomUUID())
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = UriComponentsBuilder.fromUriString(authRes.getResponse().getRedirectedUrl())
				.build()
				.getQueryParams()
				.getFirst("code");
		assertThat(code).isNotBlank();

		MvcResult tokenRes = this.mockMvc.perform(post("/realms/amr-acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("client_id", "amr-web")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readTree(tokenRes.getResponse().getContentAsString());
	}

	private static String extractBase32Secret(String html) {
		Matcher matcher = BASE32_SECRET_PATTERN.matcher(html);
		assertThat(matcher.find()).as("Expected Base32 secret in setup HTML").isTrue();
		return matcher.group(1);
	}

	private static Cookie extractCookie(MvcResult result, String name) {
		for (String header : result.getResponse().getHeaders("Set-Cookie")) {
			if (header.startsWith(name + "=")) {
				String value = header.substring((name + "=").length()).split(";", 2)[0];
				return new Cookie(name, value);
			}
		}
		return null;
	}

	private static String s256Challenge(String verifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
	}

}
