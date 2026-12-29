package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.domain.SecurityAlert;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityAlertRepository;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.infrastructure.AuditLogRepository;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.oauth2.application.RefreshTokenReuseService;
import com.yigitucun.warden.oauth2.application.RefreshTokenReuseService.ClaimResult;
import com.yigitucun.warden.oauth2.application.RefreshTokenReuseService.ClaimStatus;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.retention.application.DataRetentionResult;
import com.yigitucun.warden.retention.application.DataRetentionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class RefreshTokenReuseDetectionIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://app.reuse.test/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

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

	@Autowired
	private SecurityAlertRepository alertRepository;

	@Autowired
	private AuditLogRepository auditLogRepository;

	@Autowired
	private RefreshTokenReuseService refreshTokenReuseService;

	@Autowired
	private DataRetentionService dataRetentionService;

	private Realm realm;
	private User alice;
	private OAuth2ClientWithSecret webClient;

	@BeforeEach
	void setUp() {
		realm = realmService.create("reuse", "Reuse Detection Realm");
		alice = userService.create(realm.id(), "alice", "alice@reuse.test", "Alice", "Smith");
		credentialService.setPassword(realm.id(), alice.id(), USER_PASSWORD);

		webClient = clientService.create(
				realm.id(),
				"reuse-web",
				new OAuth2ClientSettings(
						"Reuse Web",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						300,
						3600
				)
		);
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM oauth2_refresh_token_history").update();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM oauth2_authorization_consents").update();
		jdbcClient.sql("DELETE FROM security_alerts").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jwkKeyRepository.deleteAll();
		for (Realm r : realmService.findAll()) {
			if (!r.isMaster()) {
				clientService.findAllByRealm(r.id()).forEach(c -> clientService.delete(r.id(), c.id()));
				userService.findAllByRealm(r.id()).forEach(u -> {
					credentialService.deleteAllForUser(r.id(), u.id());
					userService.delete(r.id(), u.id());
				});
				realmService.delete(r.id());
			}
		}
	}

	@Test
	void rotatingRefreshTokensRepeatedlySucceedsAndReusingOldTokenRevokesEntireFamilyAndAlerts() throws Exception {
		Map<String, Object> initial = issueInitialTokens();
		String rt1 = (String) initial.get("refresh_token");
		assertThat(rt1).isNotBlank();

		// Rotate T1 -> T2 -> T3 normally
		Map<String, Object> rotated1 = refreshTokens(rt1);
		String rt2 = (String) rotated1.get("refresh_token");
		assertThat(rt2).isNotBlank().isNotEqualTo(rt1);

		Map<String, Object> rotated2 = refreshTokens(rt2);
		String at3 = (String) rotated2.get("access_token");
		String rt3 = (String) rotated2.get("refresh_token");
		assertThat(rt3).isNotBlank().isNotEqualTo(rt2);

		// Sanity check: latest access token is active on /oauth2/introspect
		mockMvc.perform(post("/realms/reuse/oauth2/introspect")
						.with(httpBasic("reuse-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("token", at3))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(true));

		// Replay previously rotated T1 -> MUST return invalid_grant without leaking internals
		MvcResult replayResult = mockMvc.perform(post("/realms/reuse/oauth2/token")
						.with(httpBasic("reuse-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", rt1))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"))
				.andReturn();
		assertThat(replayResult.getResponse().getContentAsString())
				.doesNotContain("reuse")
				.doesNotContain("family")
				.doesNotContain(rt1);

		// Entire token family MUST be dead: latest refresh token T3 fails
		mockMvc.perform(post("/realms/reuse/oauth2/token")
						.with(httpBasic("reuse-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", rt3))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"));

		// Access token AT3 is revoked on /oauth2/introspect and /userinfo
		mockMvc.perform(post("/realms/reuse/oauth2/introspect")
						.with(httpBasic("reuse-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("token", at3))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(false));

		mockMvc.perform(get("/realms/reuse/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + at3))
				.andExpect(status().isUnauthorized());

		// Committed DB state verification outside the handler transaction:
		// authorization row is deleted and every history row for the family is REVOKED.
		Long authCount = jdbcClient.sql("SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId")
				.param("realmId", realm.id())
				.query(Long.class)
				.single();
		assertThat(authCount).isZero();

		List<String> historyStatuses = jdbcClient.sql("""
				SELECT status FROM oauth2_refresh_token_history WHERE realm_id = :realmId
				""")
				.param("realmId", realm.id())
				.query(String.class)
				.list();
		assertThat(historyStatuses).isNotEmpty().allMatch("REVOKED"::equals);

		// Guard check: releaseUnrotatedClaim MUST NOT resurrect a REVOKED row.
		refreshTokenReuseService.releaseUnrotatedClaim(
				realm.id(), WardenOAuth2AuthorizationService.sha256Hex(rt1));
		String statusAfterRelease = jdbcClient.sql("""
				SELECT status FROM oauth2_refresh_token_history
				WHERE realm_id = :realmId AND token_hash = :hash
				""")
				.param("realmId", realm.id())
				.param("hash", WardenOAuth2AuthorizationService.sha256Hex(rt1))
				.query(String.class)
				.single();
		assertThat(statusAfterRelease).isEqualTo("REVOKED");

		// High-severity SecurityAlert recorded without raw token values
		List<SecurityAlert> alerts = alertRepository.findByRealm(realm.id());
		assertThat(alerts).hasSize(1);
		SecurityAlert alert = alerts.getFirst();
		assertThat(alert.alertType()).isEqualTo(RefreshTokenReuseService.ALERT_TYPE_REFRESH_TOKEN_REUSE);
		assertThat(alert.severity()).isEqualTo(SecurityAlertSeverity.HIGH);
		assertThat(alert.subjectUsername()).isEqualTo("alice");
		assertThat(alert.clientKey()).isEqualTo("reuse-web");
		assertThat(alert.metadataJson())
				.contains("reuse-web")
				.contains("authorizationId")
				.doesNotContain(rt1)
				.doesNotContain(rt2)
				.doesNotContain(rt3);

		// Audit log recorded without raw token values
		var auditLogs = jdbcClient.sql("""
				SELECT action, target_id, details FROM audit_logs
				WHERE realm_id = :realmId AND action = :action
				""")
				.param("realmId", realm.id())
				.param("action", AuditAction.REFRESH_TOKEN_REUSE_DETECTED.name())
				.query((rs, rowNum) -> rs.getString("action") + "|" + rs.getString("target_id") + "|" + rs.getString("details"))
				.list();
		assertThat(auditLogs).hasSize(1);
		assertThat(auditLogs.getFirst())
				.contains("reuse-web")
				.contains("alice")
				.doesNotContain(rt1)
				.doesNotContain(rt3);
	}

	@Test
	void unknownRefreshTokenReturnsInvalidGrantWithoutFalsePositiveAlert() throws Exception {
		mockMvc.perform(post("/realms/reuse/oauth2/token")
						.with(httpBasic("reuse-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", "completely-unknown-random-token-value"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"));

		assertThat(alertRepository.findByRealm(realm.id())).isEmpty();
		Long reuseAuditCount = jdbcClient.sql("""
				SELECT COUNT(*) FROM audit_logs
				WHERE realm_id = :realmId AND action = :action
				""")
				.param("realmId", realm.id())
				.param("action", AuditAction.REFRESH_TOKEN_REUSE_DETECTED.name())
				.query(Long.class)
				.single();
		assertThat(reuseAuditCount).isZero();
	}

	@Test
	void concurrentDoubleRefreshAllowsAtMostOneClaimAndRevokesFamilyOnContention() throws Exception {
		Map<String, Object> initial = issueInitialTokens();
		String rt1 = (String) initial.get("refresh_token");
		String tokenHash = WardenOAuth2AuthorizationService.sha256Hex(rt1);

		CountDownLatch startGate = new CountDownLatch(1);
		try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
			Future<ClaimResult> f1 = pool.submit(() -> {
				startGate.await();
				return refreshTokenReuseService.claimForRotation(
						realm.id(), webClient.client().id(), "reuse-web", tokenHash, "203.0.113.10", "TestAgent/1");
			});
			Future<ClaimResult> f2 = pool.submit(() -> {
				startGate.await();
				return refreshTokenReuseService.claimForRotation(
						realm.id(), webClient.client().id(), "reuse-web", tokenHash, "203.0.113.11", "TestAgent/2");
			});
			startGate.countDown();

			ClaimResult r1 = f1.get(10, TimeUnit.SECONDS);
			ClaimResult r2 = f2.get(10, TimeUnit.SECONDS);
			List<ClaimStatus> statuses = List.of(r1.status(), r2.status());

			assertThat(statuses).containsExactlyInAnyOrder(ClaimStatus.CLAIMED, ClaimStatus.REUSE_DETECTED);
			String authId = r1.authorizationId() != null ? r1.authorizationId() : r2.authorizationId();
			assertThat(authId).isNotNull();
			assertThat(refreshTokenReuseService.isFamilyRevoked(realm.id(), authId)).isTrue();
			assertThat(alertRepository.findByRealm(realm.id())).hasSize(1);
		}
	}

	@Test
	void retentionCleanupPurgesExpiredHistoryAndPreservesActiveRows() {
		String expiredHash = WardenOAuth2AuthorizationService.sha256Hex("expired-" + UUID.randomUUID());
		String activeHash = WardenOAuth2AuthorizationService.sha256Hex("active-" + UUID.randomUUID());
		Instant now = Instant.now();

		jdbcClient.sql("""
				INSERT INTO oauth2_refresh_token_history (
					token_hash, realm_id, authorization_id, registered_client_id, principal_name, status, expires_at, created_at
				) VALUES
					(:expiredHash, :realmId, 'auth-old', :clientId, 'alice', 'CONSUMED', :expiredAt, :oldCreatedAt),
					(:activeHash, :realmId, 'auth-new', :clientId, 'alice', 'ACTIVE', :futureAt, :now)
				""")
				.param("expiredHash", expiredHash)
				.param("activeHash", activeHash)
				.param("realmId", realm.id())
				.param("clientId", webClient.client().id())
				.param("expiredAt", Timestamp.from(now.minus(Duration.ofDays(30))))
				.param("oldCreatedAt", Timestamp.from(now.minus(Duration.ofDays(31))))
				.param("futureAt", Timestamp.from(now.plus(Duration.ofDays(1))))
				.param("now", Timestamp.from(now))
				.update();

		DataRetentionResult result = dataRetentionService.runCleanup();
		assertThat(result.oauth2RefreshTokenHistoryDeleted()).isEqualTo(1);

		List<String> remaining = jdbcClient.sql("SELECT token_hash FROM oauth2_refresh_token_history")
				.query(String.class)
				.list();
		assertThat(remaining).containsExactly(activeHash);
	}

	private Map<String, Object> issueInitialTokens() throws Exception {
		String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-warden-reuse-verifier";
		String challenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));

		MvcResult unauth = mockMvc.perform(get("/realms/reuse/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "reuse-web")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile")
						.queryParam("state", "state-reuse")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie preLogin = unauth.getResponse().getCookie("SESSION");

		MvcResult login = mockMvc.perform(post("/realms/reuse/login")
						.cookie(preLogin)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie authedSession = login.getResponse().getCookie("SESSION");
		String savedUrl = login.getResponse().getRedirectedUrl();

		MvcResult authorize = mockMvc.perform(get(URI.create(savedUrl))
						.cookie(authedSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		UriComponents cb = UriComponentsBuilder.fromUriString(authorize.getResponse().getRedirectedUrl()).build();
		String code = cb.getQueryParams().getFirst("code");

		MvcResult tokenResult = mockMvc.perform(post("/realms/reuse/oauth2/token")
						.with(httpBasic("reuse-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readValue(tokenResult.getResponse().getContentAsString(), MAP_TYPE);
	}

	private Map<String, Object> refreshTokens(String refreshToken) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/reuse/oauth2/token")
						.with(httpBasic("reuse-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readValue(result.getResponse().getContentAsString(), MAP_TYPE);
	}

}
