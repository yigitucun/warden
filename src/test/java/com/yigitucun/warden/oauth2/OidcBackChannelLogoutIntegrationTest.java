package com.yigitucun.warden.oauth2;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.Ed25519JcaSupport;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutService;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutTokenService;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDelivery;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDeliveryStatus;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutDeliveryRepository;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutWorker;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.retention.application.DataRetentionResult;
import com.yigitucun.warden.retention.application.DataRetentionService;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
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
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"warden.oidc.backchannel-logout.enabled=true",
		"warden.oidc.backchannel-logout.allow-insecure-targets=true",
		"warden.oidc.backchannel-logout.max-attempts=3",
		"warden.oidc.backchannel-logout.poll-interval-ms=100",
		"warden.oidc.backchannel-logout.connect-timeout-ms=1000",
		"warden.oidc.backchannel-logout.read-timeout-ms=1000"
})
class OidcBackChannelLogoutIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://rp.acme.test/callback";
	private static final String POST_LOGOUT_URI = "https://rp.acme.test/logged-out";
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
	private RoleService roleService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private BackChannelLogoutService backChannelLogoutService;

	@Autowired
	private BackChannelLogoutDeliveryRepository backChannelLogoutDeliveryRepository;

	@Autowired
	private BackChannelLogoutWorker backChannelLogoutWorker;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private DataRetentionService dataRetentionService;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private PlatformTransactionManager transactionManager;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User aliceAcme;
	private User aliceGlobex;
	private HttpServer mockRpServer;
	private int rpPort;

	private final List<CapturedLogoutPost> capturedPosts = new CopyOnWriteArrayList<>();
	private final AtomicInteger rpStatus = new AtomicInteger(200);
	private final AtomicLong rpDelayMs = new AtomicLong(0L);
	private final AtomicInteger redirectTargetHits = new AtomicInteger(0);

	@BeforeEach
	void setUp() throws IOException {
		capturedPosts.clear();
		rpStatus.set(200);
		rpDelayMs.set(0L);
		redirectTargetHits.set(0);

		mockRpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		rpPort = mockRpServer.getAddress().getPort();

		mockRpServer.createContext("/bcl", exchange -> {
			long delay = rpDelayMs.get();
			if (delay > 0) {
				try {
					Thread.sleep(delay);
				}
				catch (InterruptedException ex) {
					Thread.currentThread().interrupt();
				}
			}
			String rawBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			capturedPosts.add(new CapturedLogoutPost(
					exchange.getRequestURI().getPath(),
					exchange.getRequestMethod(),
					exchange.getRequestHeaders().getFirst("Content-Type"),
					rawBody,
					extractLogoutTokenParam(rawBody)
			));
			int statusCode = rpStatus.get();
			if (statusCode == 204) {
				exchange.sendResponseHeaders(204, -1);
			}
			else {
				byte[] resp = ("rp-" + statusCode).getBytes(StandardCharsets.UTF_8);
				exchange.sendResponseHeaders(statusCode, resp.length);
				exchange.getResponseBody().write(resp);
			}
			exchange.close();
		});

		mockRpServer.createContext("/bcl-redirect", exchange -> {
			exchange.getRequestBody().readAllBytes();
			exchange.getResponseHeaders().add("Location", "http://127.0.0.1:" + rpPort + "/bcl-redirect-target");
			exchange.sendResponseHeaders(302, -1);
			exchange.close();
		});

		mockRpServer.createContext("/bcl-redirect-target", exchange -> {
			redirectTargetHits.incrementAndGet();
			exchange.sendResponseHeaders(200, -1);
			exchange.close();
		});

		mockRpServer.start();

		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), admin.id());
		credentialService.setPassword(masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		aliceAcme = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Acme");
		credentialService.setPassword(acmeRealm.id(), aliceAcme.id(), USER_PASSWORD);

		aliceGlobex = userService.create(globexRealm.id(), "alice", "alice@globex.test", "Alice", "Globex");
		credentialService.setPassword(globexRealm.id(), aliceGlobex.id(), USER_PASSWORD);

		jdbcClient.sql("DELETE FROM oidc_backchannel_logout_deliveries").update();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		if (mockRpServer != null) {
			mockRpServer.stop(0);
		}
		jdbcClient.sql("DELETE FROM oidc_backchannel_logout_deliveries").update();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM SPRING_SESSION").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		jwkKeyRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			clientService.findAllByRealm(realm.id()).forEach(c -> clientService.delete(realm.id(), c.id()));
			userService.findAllByRealm(realm.id()).forEach(u -> {
				credentialService.deleteAllForUser(realm.id(), u.id());
				userService.delete(realm.id(), u.id());
			});
			if (!realm.isMaster()) {
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void oidcDiscoveryPublishesBackChannelLogoutMetadata() throws Exception {
		mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.backchannel_logout_supported").value(true))
				.andExpect(jsonPath("$.backchannel_logout_session_supported").value(true));
	}

	@Test
	void idTokenIncludesOpaqueSidAndRpInitiatedLogoutDeliversSpecCompliantRs256LogoutToken() throws Exception {
		OAuth2ClientWithSecret rpClient = createOidcClient(
				acmeRealm.id(),
				"rp-web",
				"http://127.0.0.1:" + rpPort + "/bcl/rp-web",
				true
		);

		Cookie aliceCookie = login("acme", "alice", USER_PASSWORD);
		List<UserSession> sessions = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id());
		assertThat(sessions).hasSize(1);
		UserSession userSession = sessions.getFirst();
		assertThat(userSession.oidcSid()).isNotBlank();
		assertThat(userSession.oidcSid()).isNotEqualTo(userSession.sessionId());
		assertThat(userSession.oidcSid()).isNotEqualTo(aliceCookie.getValue());

		String idToken = authorizeAndExchangeIdToken("acme", aliceCookie, rpClient, "nonce-value-should-never-leak");
		SignedJWT idJwt = SignedJWT.parse(idToken);
		String idTokenSid = idJwt.getJWTClaimsSet().getStringClaim("sid");
		assertThat(idTokenSid).isEqualTo(userSession.oidcSid());
		assertThat(idTokenSid).isNotEqualTo(userSession.sessionId());
		assertThat(idTokenSid).isNotEqualTo(aliceCookie.getValue());
		assertThat(idJwt.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo("nonce-value-should-never-leak");

		// RP-initiated logout via /connect/logout
		mockMvc.perform(get("/realms/acme/connect/logout")
						.cookie(aliceCookie)
						.queryParam("id_token_hint", idToken)
						.queryParam("post_logout_redirect_uri", POST_LOGOUT_URI))
				.andExpect(status().is3xxRedirection());

		awaitCondition(() -> !capturedPosts.isEmpty(), 5_000);
		assertThat(capturedPosts).hasSize(1);

		CapturedLogoutPost post = capturedPosts.getFirst();
		assertThat(post.method()).isEqualTo("POST");
		assertThat(post.contentType()).isEqualTo("application/x-www-form-urlencoded");
		assertThat(post.rawBody()).startsWith("logout_token=");
		assertThat(post.logoutToken()).isNotBlank();

		SignedJWT logoutJwt = SignedJWT.parse(post.logoutToken());
		verifySpecCompliantLogoutToken(
				logoutJwt,
				"acme",
				"http://localhost/realms/acme",
				"rp-web",
				idJwt.getJWTClaimsSet().getSubject(),
				idTokenSid,
				JWSAlgorithm.RS256
		);

		awaitCondition(() -> {
			List<BackChannelLogoutDelivery> deliveries = backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 10);
			return !deliveries.isEmpty() && deliveries.getFirst().status() == BackChannelLogoutDeliveryStatus.DELIVERED;
		}, 5_000);

		BackChannelLogoutDelivery delivery = backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 10).getFirst();
		assertThat(delivery.status()).isEqualTo(BackChannelLogoutDeliveryStatus.DELIVERED);
		assertThat(delivery.lastHttpStatus()).isEqualTo(200);
		assertThat(delivery.attemptCount()).isEqualTo(1);
		assertThat(delivery.deliveredAt()).isNotNull();

		// Audit logs recorded without leaking raw logout_token
		List<AuditLog> auditLogs = auditLogService.findPageByRealm(acmeRealm.id(), null, 0, 50).items();
		assertThat(auditLogs).anyMatch(l -> AuditAction.BACKCHANNEL_LOGOUT_ENQUEUED.name().equals(l.action()));
		assertThat(auditLogs).anyMatch(l -> AuditAction.BACKCHANNEL_LOGOUT_DELIVERED.name().equals(l.action()));
		for (AuditLog log : auditLogs) {
			if (log.details() != null) {
				assertThat(log.details()).doesNotContain(post.logoutToken());
			}
		}
	}

	@Test
	void edDsaAndEs256LogoutTokensVerifyAgainstRealmJwksAndSupport204NoContent() throws Exception {
		OAuth2ClientWithSecret rpClient = createOidcClient(
				acmeRealm.id(),
				"rp-eddsa",
				"http://127.0.0.1:" + rpPort + "/bcl/eddsa",
				true
		);

		// Rotate realm signing key to EdDSA
		jwkKeyService.rotateKey(acmeRealm.id(), JwkKey.ALGORITHM_EDDSA);
		rpStatus.set(204);

		Cookie aliceCookie = login("acme", "alice", USER_PASSWORD);
		String idToken = authorizeAndExchangeIdToken("acme", aliceCookie, rpClient, "eddsa-nonce");
		SignedJWT idJwt = SignedJWT.parse(idToken);

		// Standard realm logout (/realms/acme/logout)
		mockMvc.perform(post("/realms/acme/logout")
						.cookie(aliceCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		awaitCondition(() -> !capturedPosts.isEmpty(), 5_000);
		SignedJWT edDsaLogoutJwt = SignedJWT.parse(capturedPosts.getFirst().logoutToken());
		verifySpecCompliantLogoutToken(
				edDsaLogoutJwt,
				"acme",
				"http://localhost/realms/acme",
				"rp-eddsa",
				idJwt.getJWTClaimsSet().getSubject(),
				idJwt.getJWTClaimsSet().getStringClaim("sid"),
				JWSAlgorithm.EdDSA
		);

		awaitCondition(() -> {
			List<BackChannelLogoutDelivery> deliveries = backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 10);
			return !deliveries.isEmpty() && deliveries.getFirst().status() == BackChannelLogoutDeliveryStatus.DELIVERED;
		}, 5_000);
		assertThat(backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 10).getFirst().lastHttpStatus())
				.isEqualTo(204);

		// Rotate realm signing key to ES256 and test again
		capturedPosts.clear();
		rpStatus.set(200);
		jwkKeyService.rotateKey(acmeRealm.id(), JwkKey.ALGORITHM_ES256);

		Cookie aliceCookie2 = login("acme", "alice", USER_PASSWORD);
		String idToken2 = authorizeAndExchangeIdToken("acme", aliceCookie2, rpClient, "es256-nonce");
		SignedJWT idJwt2 = SignedJWT.parse(idToken2);

		mockMvc.perform(post("/realms/acme/logout")
						.cookie(aliceCookie2)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		awaitCondition(() -> !capturedPosts.isEmpty(), 5_000);
		SignedJWT es256LogoutJwt = SignedJWT.parse(capturedPosts.getFirst().logoutToken());
		verifySpecCompliantLogoutToken(
				es256LogoutJwt,
				"acme",
				"http://localhost/realms/acme",
				"rp-eddsa",
				idJwt2.getJWTClaimsSet().getSubject(),
				idJwt2.getJWTClaimsSet().getStringClaim("sid"),
				JWSAlgorithm.ES256
		);
	}

	@Test
	void adminSingleSessionRevokeAndAccountOtherSessionRevokeDeliverTargetedSid() throws Exception {
		OAuth2ClientWithSecret rpClient = createOidcClient(
				acmeRealm.id(),
				"rp-sessions",
				"http://127.0.0.1:" + rpPort + "/bcl/sessions",
				true
		);
		// Client without backchannel_logout_uri must produce ZERO deliveries
		OAuth2ClientWithSecret plainClient = createOidcClient(acmeRealm.id(), "rp-plain", null, false);

		Cookie session1 = login("acme", "alice", USER_PASSWORD);
		Cookie session2 = login("acme", "alice", USER_PASSWORD);

		String idToken1 = authorizeAndExchangeIdToken("acme", session1, rpClient, null);
		authorizeAndExchangeIdToken("acme", session1, plainClient, null);
		String idToken2 = authorizeAndExchangeIdToken("acme", session2, rpClient, null);

		String sid1 = SignedJWT.parse(idToken1).getJWTClaimsSet().getStringClaim("sid");
		String sid2 = SignedJWT.parse(idToken2).getJWTClaimsSet().getStringClaim("sid");
		assertThat(sid1).isNotEqualTo(sid2);

		List<UserSession> activeSessions = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id());
		UUID session1Id = activeSessions.stream()
				.filter(s -> sid1.equals(s.oidcSid()))
				.findFirst()
				.orElseThrow()
				.id();

		// 1. Admin revokes ONLY session 1
		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD);
		mockMvc.perform(delete("/admin/realms/acme/sessions/" + session1Id)
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());

		awaitCondition(() -> capturedPosts.size() == 1, 5_000);
		SignedJWT logout1 = SignedJWT.parse(capturedPosts.getFirst().logoutToken());
		assertThat(logout1.getJWTClaimsSet().getAudience()).containsExactly("rp-sessions");
		assertThat(logout1.getJWTClaimsSet().getStringClaim("sid")).isEqualTo(sid1);

		// 2. Account Portal revokes other active sessions (keeping a newly logged-in session3)
		capturedPosts.clear();
		Cookie session3 = login("acme", "alice", USER_PASSWORD);
		mockMvc.perform(post("/realms/acme/account/sessions/revoke-others")
						.cookie(session3)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		awaitCondition(() -> capturedPosts.size() == 1, 5_000);
		SignedJWT logout2 = SignedJWT.parse(capturedPosts.getFirst().logoutToken());
		assertThat(logout2.getJWTClaimsSet().getStringClaim("sid")).isEqualTo(sid2);
	}

	@Test
	void singleAndMultiSessionRevocationRevokeTargetRefreshTokensAndKeepSurvivingSessionValid() throws Exception {
		OAuth2ClientWithSecret rpClient = createOidcClient(
				acmeRealm.id(),
				"rp-rt-revoke",
				"http://127.0.0.1:" + rpPort + "/bcl/rt-revoke",
				true
		);

		Cookie session1 = login("acme", "alice", USER_PASSWORD);
		Cookie session2 = login("acme", "alice", USER_PASSWORD);
		Cookie session3 = login("acme", "alice", USER_PASSWORD);

		Map<String, Object> tokens1 = authorizeAndExchangeTokens("acme", session1, rpClient, null);
		Map<String, Object> tokens2 = authorizeAndExchangeTokens("acme", session2, rpClient, null);
		Map<String, Object> tokens3 = authorizeAndExchangeTokens("acme", session3, rpClient, null);

		String sid1 = SignedJWT.parse((String) tokens1.get("id_token")).getJWTClaimsSet().getStringClaim("sid");
		String access1 = (String) tokens1.get("access_token");
		String refresh1 = (String) tokens1.get("refresh_token");
		String access2 = (String) tokens2.get("access_token");
		String refresh2 = (String) tokens2.get("refresh_token");
		String refresh3 = (String) tokens3.get("refresh_token");

		UUID session1Id = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id()).stream()
				.filter(s -> sid1.equals(s.oidcSid()))
				.findFirst()
				.orElseThrow()
				.id();

		// 1. Admin revokes ONLY session 1 (SINGLE_SESSION)
		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD);
		mockMvc.perform(delete("/admin/realms/acme/sessions/" + session1Id)
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());

		// Session 1 refresh token fails with invalid_grant and access token introspects active=false
		mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refresh1))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"));
		mockMvc.perform(post("/realms/acme/oauth2/introspect")
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("token", access1))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(false));

		// Session 2 refresh token STILL works before revoke-others
		MvcResult s2Rotate = mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refresh2))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> s2RotatedBody = JSON_MAPPER.readValue(s2Rotate.getResponse().getContentAsString(), MAP_TYPE);
		String refresh2Rotated = (String) s2RotatedBody.get("refresh_token");
		String access2Rotated = (String) s2RotatedBody.get("access_token");

		// 2. Account Portal revokes other sessions while keeping session 3 (MULTIPLE_SESSIONS)
		mockMvc.perform(post("/realms/acme/account/sessions/revoke-others")
						.cookie(session3)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		// Session 2 rotated refresh token & access tokens are now revoked
		mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refresh2Rotated))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"));
		mockMvc.perform(post("/realms/acme/oauth2/introspect")
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("token", access2Rotated))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(false));
		mockMvc.perform(post("/realms/acme/oauth2/introspect")
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("token", access2))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(false));

		// Surviving session 3 refresh token remains valid
		mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refresh3))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.access_token").isNotEmpty());
	}

	@Test
	void adminRevokeAllSessionsRespectsSessionRequiredAndDeduplicatesCleanly() throws Exception {
		OAuth2ClientWithSecret rpSessionRequired = createOidcClient(
				acmeRealm.id(),
				"rp-sid-req",
				"http://127.0.0.1:" + rpPort + "/bcl/sid-req",
				true
		);
		OAuth2ClientWithSecret rpSubOnly = createOidcClient(
				acmeRealm.id(),
				"rp-sub-only",
				"http://127.0.0.1:" + rpPort + "/bcl/sub-only",
				false
		);
		OAuth2ClientWithSecret globexRp = createOidcClient(
				globexRealm.id(),
				"globex-rp",
				"http://127.0.0.1:" + rpPort + "/bcl/globex",
				true
		);

		Cookie acmeSession1 = login("acme", "alice", USER_PASSWORD);
		Cookie acmeSession2 = login("acme", "alice", USER_PASSWORD);
		Cookie globexSession = login("globex", "alice", USER_PASSWORD);

		String s1IdTokenReq = authorizeAndExchangeIdToken("acme", acmeSession1, rpSessionRequired, null);
		// Authorize twice on same session to verify deduplication
		authorizeAndExchangeIdToken("acme", acmeSession1, rpSessionRequired, null);
		String s2IdTokenReq = authorizeAndExchangeIdToken("acme", acmeSession2, rpSessionRequired, null);

		authorizeAndExchangeIdToken("acme", acmeSession1, rpSubOnly, null);
		authorizeAndExchangeIdToken("acme", acmeSession2, rpSubOnly, null);

		authorizeAndExchangeIdToken("globex", globexSession, globexRp, null);

		String sid1 = SignedJWT.parse(s1IdTokenReq).getJWTClaimsSet().getStringClaim("sid");
		String sid2 = SignedJWT.parse(s2IdTokenReq).getJWTClaimsSet().getStringClaim("sid");

		// Admin revokes all sessions for alice in acme
		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD);
		mockMvc.perform(post("/admin/realms/acme/users/" + aliceAcme.id() + "/sessions/revoke-all")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());

		// Expect exactly 3 deliveries: 2 for rp-sid-req (sid1 & sid2) + 1 sub-only for rp-sub-only
		awaitCondition(() -> capturedPosts.size() == 3, 5_000);
		Thread.sleep(250);
		assertThat(capturedPosts).hasSize(3);

		List<SignedJWT> sidReqTokens = capturedPosts.stream()
				.filter(p -> p.path().equals("/bcl/sid-req"))
				.map(OidcBackChannelLogoutIntegrationTest::parseJwtUnchecked)
				.toList();
		assertThat(sidReqTokens).hasSize(2);
		assertThat(sidReqTokens.stream().map(t -> getClaimString(t, "sid")).toList())
				.containsExactlyInAnyOrder(sid1, sid2);

		List<SignedJWT> subOnlyTokens = capturedPosts.stream()
				.filter(p -> p.path().equals("/bcl/sub-only"))
				.map(OidcBackChannelLogoutIntegrationTest::parseJwtUnchecked)
				.toList();
		assertThat(subOnlyTokens).hasSize(1);
		assertThat(subOnlyTokens.getFirst().getJWTClaimsSet().getSubject()).isEqualTo(aliceAcme.id().toString());
		assertThat(subOnlyTokens.getFirst().getJWTClaimsSet().getClaim("sid")).isNull();

		// Cross-realm isolation: Globex RP received ZERO logout tokens
		assertThat(capturedPosts).noneMatch(p -> p.path().equals("/bcl/globex"));
		assertThat(backChannelLogoutService.findRecentByRealm(globexRealm.id(), 10)).isEmpty();
	}

	@Test
	void disablingUserTriggersBackChannelLogoutAndMismatchedSidOnConnectLogoutIsRejected() throws Exception {
		OAuth2ClientWithSecret rpClient = createOidcClient(
				acmeRealm.id(),
				"rp-disable",
				"http://127.0.0.1:" + rpPort + "/bcl/disable",
				true
		);

		Cookie session1 = login("acme", "alice", USER_PASSWORD);
		Cookie session2 = login("acme", "alice", USER_PASSWORD);
		String idToken1 = authorizeAndExchangeIdToken("acme", session1, rpClient, null);
		authorizeAndExchangeIdToken("acme", session2, rpClient, null);

		// Mismatched sid on /connect/logout (session1's id_token_hint presented with session2 cookie) -> 400
		mockMvc.perform(get("/realms/acme/connect/logout")
						.cookie(session2)
						.queryParam("id_token_hint", idToken1)
						.queryParam("post_logout_redirect_uri", POST_LOGOUT_URI))
				.andExpect(status().isBadRequest());
		assertThat(capturedPosts).isEmpty();

		// Admin disabling Alice revokes all active sessions and delivers back-channel logout tokens
		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD);
		mockMvc.perform(post("/admin/realms/acme/users/" + aliceAcme.id() + "/status")
						.cookie(adminCookie)
						.with(csrf())
						.param("enabled", "false"))
				.andExpect(status().is3xxRedirection());

		awaitCondition(() -> capturedPosts.size() == 2, 5_000);
		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id())).isEmpty();
	}

	@Test
	void http400MarksPermanentFailedWithoutRetryHttp500RetriesWithFreshJtiAnd302IsNotFollowed() throws Exception {
		// Pause background worker so we control exact delivery attempts deterministically
		backChannelLogoutWorker.stop();
		try {
			OAuth2ClientWithSecret rp400 = createOidcClient(
					acmeRealm.id(), "rp-400", "http://127.0.0.1:" + rpPort + "/bcl/400", true);
			OAuth2ClientWithSecret rp500 = createOidcClient(
					acmeRealm.id(), "rp-500", "http://127.0.0.1:" + rpPort + "/bcl/500", true);
			OAuth2ClientWithSecret rpRedirect = createOidcClient(
					acmeRealm.id(), "rp-redir", "http://127.0.0.1:" + rpPort + "/bcl-redirect", true);

			// 1. 400 Bad Request -> permanent FAILED after 1 attempt, no retry
			rpStatus.set(400);
			Cookie c1 = login("acme", "alice", USER_PASSWORD);
			authorizeAndExchangeIdToken("acme", c1, rp400, null);
			mockMvc.perform(post("/realms/acme/logout").cookie(c1).with(csrf()))
					.andExpect(status().is3xxRedirection());

			assertThat(backChannelLogoutService.processDueBatch()).isEqualTo(1);
			BackChannelLogoutDelivery d400 = backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 10).getFirst();
			assertThat(d400.status()).isEqualTo(BackChannelLogoutDeliveryStatus.FAILED);
			assertThat(d400.attemptCount()).isEqualTo(1);
			assertThat(d400.lastHttpStatus()).isEqualTo(400);

			// Even if clock advances, 400 FAILED is never re-claimed
			jdbcClient.sql("UPDATE oidc_backchannel_logout_deliveries SET next_attempt_at = now() - interval '1 hour' WHERE id = :id")
					.param("id", d400.id())
					.update();
			assertThat(backChannelLogoutService.processDueBatch()).isZero();
			assertThat(capturedPosts).hasSize(1);

			// 2. 500 Internal Server Error -> retries up to max_attempts (3) with fresh jti per attempt
			capturedPosts.clear();
			rpStatus.set(500);
			Cookie c2 = login("acme", "alice", USER_PASSWORD);
			authorizeAndExchangeIdToken("acme", c2, rp500, null);
			mockMvc.perform(post("/realms/acme/logout").cookie(c2).with(csrf()))
					.andExpect(status().is3xxRedirection());

			assertThat(backChannelLogoutService.processDueBatch()).isEqualTo(1);
			BackChannelLogoutDelivery d500 = backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 10).getFirst();
			assertThat(d500.status()).isEqualTo(BackChannelLogoutDeliveryStatus.PENDING);
			assertThat(d500.attemptCount()).isEqualTo(1);
			assertThat(d500.lastHttpStatus()).isEqualTo(500);
			assertThat(d500.nextAttemptAt()).isAfter(Instant.now().plusSeconds(5));
			String firstJti = d500.logoutTokenJti();

			for (int attempt = 2; attempt <= 3; attempt++) {
				jdbcClient.sql("UPDATE oidc_backchannel_logout_deliveries SET next_attempt_at = now() - interval '1 second' WHERE id = :id")
						.param("id", d500.id())
						.update();
				assertThat(backChannelLogoutService.processDueBatch()).isEqualTo(1);
			}
			BackChannelLogoutDelivery d500Final = backChannelLogoutService.findByRealmAndId(acmeRealm.id(), d500.id())
					.orElseThrow();
			assertThat(d500Final.status()).isEqualTo(BackChannelLogoutDeliveryStatus.FAILED);
			assertThat(d500Final.attemptCount()).isEqualTo(3);
			assertThat(d500Final.logoutTokenJti()).isNotEqualTo(firstJti);
			assertThat(capturedPosts).hasSize(3);

			// Verify cross-realm lookup returns empty
			assertThat(backChannelLogoutService.findByRealmAndId(globexRealm.id(), d500.id())).isEmpty();

			// 3. 302 Redirect -> NOT followed, permanent FAILED
			Cookie c3 = login("acme", "alice", USER_PASSWORD);
			authorizeAndExchangeIdToken("acme", c3, rpRedirect, null);
			mockMvc.perform(post("/realms/acme/logout").cookie(c3).with(csrf()))
					.andExpect(status().is3xxRedirection());

			assertThat(backChannelLogoutService.processDueBatch()).isEqualTo(1);
			BackChannelLogoutDelivery dRedir = backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 10).getFirst();
			assertThat(dRedir.status()).isEqualTo(BackChannelLogoutDeliveryStatus.FAILED);
			assertThat(dRedir.lastHttpStatus()).isEqualTo(302);
			assertThat(dRedir.lastError()).contains("Redirects are not followed");
			assertThat(redirectTargetHits.get()).isZero();
		}
		finally {
			backChannelLogoutWorker.start();
		}
	}

	@Test
	void slowRpEndpointNeverBlocksUserLogoutAndRollbackDropsDelivery() throws Exception {
		OAuth2ClientWithSecret slowRp = createOidcClient(
				acmeRealm.id(), "rp-slow", "http://127.0.0.1:" + rpPort + "/bcl/slow", true);
		rpDelayMs.set(800L);

		Cookie aliceCookie = login("acme", "alice", USER_PASSWORD);
		authorizeAndExchangeIdToken("acme", aliceCookie, slowRp, null);

		long startNanos = System.nanoTime();
		mockMvc.perform(post("/realms/acme/logout")
						.cookie(aliceCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());
		long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
		assertThat(elapsedMs).as("User logout must not wait for slow RP HTTP POST").isLessThan(600L);

		// Transactional rollback drops enqueued delivery atomically
		Cookie c2 = login("acme", "alice", USER_PASSWORD);
		String idToken2 = authorizeAndExchangeIdToken("acme", c2, slowRp, null);
		String sid2 = SignedJWT.parse(idToken2).getJWTClaimsSet().getStringClaim("sid");
		int beforeCount = backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 50).size();

		TransactionTemplate tx = new TransactionTemplate(transactionManager);
		tx.executeWithoutResult(status -> {
			int enqueued = backChannelLogoutService.enqueueForSession(acmeRealm.id(), aliceAcme.id(), "alice", sid2);
			assertThat(enqueued).isEqualTo(1);
			status.setRollbackOnly();
		});
		assertThat(backChannelLogoutService.findRecentByRealm(acmeRealm.id(), 50)).hasSize(beforeCount);
	}

	@Test
	void adminUiRestApiExportImportAndRetentionAllWorkEndToEnd() throws Exception {
		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD);
		OAuth2ClientWithSecret client = createOidcClient(acmeRealm.id(), "rp-mgmt", null, false);

		// 1. Admin UI URLs tab saves backchannelLogoutUri + backchannelLogoutSessionRequired
		mockMvc.perform(post("/admin/realms/acme/clients/" + client.client().id() + "/urls")
						.cookie(adminCookie)
						.with(csrf())
						.param("redirectUris", REDIRECT_URI)
						.param("postLogoutRedirectUris", POST_LOGOUT_URI)
						.param("backchannelLogoutUri", "https://rp.example.com/oidc/backchannel-logout")
						.param("backchannelLogoutSessionRequired", "true"))
				.andExpect(status().is3xxRedirection());

		OAuth2Client updated = clientService.getById(acmeRealm.id(), client.client().id());
		assertThat(updated.backchannelLogoutUri()).isEqualTo("https://rp.example.com/oidc/backchannel-logout");
		assertThat(updated.backchannelLogoutSessionRequired()).isTrue();

		// URLs tab renders saved values
		mockMvc.perform(get("/admin/realms/acme/clients/" + client.client().id() + "?tab=urls")
						.cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("https://rp.example.com/oidc/backchannel-logout")))
				.andExpect(content().string(containsString("backchannelLogoutSessionRequired")));

		// Admin UI rejects SSRF private IP with 422 inline validation error
		mockMvc.perform(post("/admin/realms/acme/clients/" + client.client().id() + "/urls")
						.cookie(adminCookie)
						.with(csrf())
						.param("redirectUris", REDIRECT_URI)
						.param("backchannelLogoutUri", "https://169.254.169.254/latest/meta-data"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Back-channel logout URI")));

		// 2. Client REST API POST + GET + PATCH
		OAuth2ClientWithSecret apiM2m = clientService.create(
				masterRealm.id(),
				"bcl-api-admin",
				new OAuth2ClientSettings(
						"BCL API Admin",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false,
						false,
						900,
						3600
				)
		);
		String adminToken = obtainM2mToken("master", "bcl-api-admin", apiM2m.rawClientSecret());

		mockMvc.perform(post("/api/v1/realms/acme/clients")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "clientId": "rp-api",
								  "clientName": "RP API Client",
								  "authenticationMethods": ["client_secret_basic"],
								  "grantTypes": ["authorization_code"],
								  "redirectUris": ["https://rp-api.example.com/cb"],
								  "scopes": ["openid"],
								  "backchannelLogoutUri": "https://rp-api.example.com/bcl",
								  "backchannelLogoutSessionRequired": true
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.backchannelLogoutUri").value("https://rp-api.example.com/bcl"))
				.andExpect(jsonPath("$.backchannelLogoutSessionRequired").value(true));

		mockMvc.perform(patch("/api/v1/realms/acme/clients/rp-api")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "backchannelLogoutUri": "https://rp-api.example.com/bcl-v2",
								  "backchannelLogoutSessionRequired": false
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.backchannelLogoutUri").value("https://rp-api.example.com/bcl-v2"))
				.andExpect(jsonPath("$.backchannelLogoutSessionRequired").value(false));

		// 3. Realm Export / Import round-trip
		String exportedJson = realmExportService.export(acmeRealm.id(), RealmExportFormat.JSON);
		assertThat(exportedJson).contains("\"backchannelLogoutUri\"");
		assertThat(exportedJson).contains("https://rp.example.com/oidc/backchannel-logout");

		String importedJson = exportedJson.replace("\"slug\" : \"acme\"", "\"slug\" : \"acme-cloned\"")
				.replace("\"slug\":\"acme\"", "\"slug\":\"acme-cloned\"");
		realmImportService.importConfig(importedJson, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY);

		Realm clonedRealm = realmService.getByName("acme-cloned");
		OAuth2Client clonedClient = clientService.findByClientId(clonedRealm.id(), "rp-mgmt").orElseThrow();
		assertThat(clonedClient.backchannelLogoutUri()).isEqualTo("https://rp.example.com/oidc/backchannel-logout");
		assertThat(clonedClient.backchannelLogoutSessionRequired()).isTrue();
		OAuth2Client clonedApiClient = clientService.findByClientId(clonedRealm.id(), "rp-api").orElseThrow();
		assertThat(clonedApiClient.backchannelLogoutUri()).isEqualTo("https://rp-api.example.com/bcl-v2");
		assertThat(clonedApiClient.backchannelLogoutSessionRequired()).isFalse();

		// 4. DataRetention purges expired back-channel logout deliveries
		UUID oldDeliveredId = UUID.randomUUID();
		jdbcClient.sql("""
				INSERT INTO oidc_backchannel_logout_deliveries (
				    id, realm_id, registered_client_id, client_id, user_id, oidc_sid,
				    issuer, target_uri, logout_token_jti, subject, status,
				    attempt_count, max_attempts, next_attempt_at, last_http_status,
				    created_at, delivered_at
				)
				VALUES (
				    :id, :realmId, :regClientId, 'rp-mgmt', :userId, 'old-sid',
				    'http://localhost/realms/acme', 'https://rp.example.com/oidc/backchannel-logout',
				    'old-jti', 'sub-1', 'DELIVERED',
				    1, 5, now() - interval '45 days', 200,
				    now() - interval '45 days', now() - interval '45 days'
				)
				""")
				.param("id", oldDeliveredId)
				.param("realmId", acmeRealm.id())
				.param("regClientId", client.client().id())
				.param("userId", aliceAcme.id())
				.update();

		DataRetentionResult retentionResult = dataRetentionService.runCleanup();
		assertThat(retentionResult.lockAcquired()).isTrue();
		assertThat(retentionResult.backchannelLogoutDeliveriesDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(backChannelLogoutService.findByRealmAndId(acmeRealm.id(), oldDeliveredId)).isEmpty();
	}

	@Test
	void poisonPillCrashLoopTransitionsToFailedAndEnforcesRealmScopedUpdates() {
		backChannelLogoutWorker.stop();
		try {
			OAuth2ClientWithSecret client = createOidcClient(
					acmeRealm.id(),
					"rp-poison",
					"http://127.0.0.1:" + rpPort + "/bcl/poison",
					true
			);
			Instant t0 = Instant.now().minusSeconds(600);
			UUID deliveryId = UUID.randomUUID();
			backChannelLogoutDeliveryRepository.insert(new BackChannelLogoutDelivery(
					deliveryId,
					acmeRealm.id(),
					client.client().id(),
					client.client().clientId(),
					aliceAcme.id(),
					"sid-poison",
					"http://localhost/realms/acme",
					"http://127.0.0.1:" + rpPort + "/bcl/poison",
					"jti-initial",
					aliceAcme.id().toString(),
					BackChannelLogoutDeliveryStatus.PENDING,
					0,
					3,
					t0,
					null,
					null,
					t0,
					null
			));

			for (int expectedAttempt = 1; expectedAttempt <= 3; expectedAttempt++) {
				Instant pollTime = t0.plusSeconds(expectedAttempt * 180L);
				List<BackChannelLogoutDelivery> claimed = backChannelLogoutDeliveryRepository.claimDueDeliveries(
						pollTime, pollTime.plusSeconds(120), 10);
				assertThat(claimed).hasSize(1);
				assertThat(claimed.getFirst().id()).isEqualTo(deliveryId);
				assertThat(claimed.getFirst().attemptCount()).isEqualTo(expectedAttempt);
			}

			// Cross-realm mutation attempts must be ignored
			backChannelLogoutDeliveryRepository.markDelivered(
					globexRealm.id(), deliveryId, 3, "wrong-jti", 200, Instant.now());
			backChannelLogoutDeliveryRepository.markRetryScheduled(
					globexRealm.id(), deliveryId, 1, "wrong-jti", Instant.now().plusSeconds(60), 500, "wrong");
			backChannelLogoutDeliveryRepository.markFailed(
					globexRealm.id(), deliveryId, 3, "wrong-jti", 400, "wrong");
			BackChannelLogoutDelivery untouched = backChannelLogoutDeliveryRepository
					.findByRealmIdAndId(acmeRealm.id(), deliveryId)
					.orElseThrow();
			assertThat(untouched.status()).isEqualTo(BackChannelLogoutDeliveryStatus.PENDING);
			assertThat(untouched.attemptCount()).isEqualTo(3);
			assertThat(untouched.logoutTokenJti()).isEqualTo("jti-initial");

			// 4th claim after lease expiry transitions exhausted poison pill to FAILED
			Instant afterThirdLease = t0.plusSeconds(4 * 180L);
			assertThat(backChannelLogoutDeliveryRepository.claimDueDeliveries(
					afterThirdLease, afterThirdLease.plusSeconds(120), 10)).isEmpty();

			BackChannelLogoutDelivery failed = backChannelLogoutDeliveryRepository
					.findByRealmIdAndId(acmeRealm.id(), deliveryId)
					.orElseThrow();
			assertThat(failed.status()).isEqualTo(BackChannelLogoutDeliveryStatus.FAILED);
			assertThat(failed.attemptCount()).isEqualTo(3);
			assertThat(failed.lastError()).contains("exceeded maximum attempts");
		}
		finally {
			backChannelLogoutWorker.start();
		}
	}

	private void verifySpecCompliantLogoutToken(
			SignedJWT logoutJwt,
			String realmSlug,
			String expectedIssuer,
			String expectedClientId,
			String expectedSubject,
			String expectedSid,
			JWSAlgorithm expectedAlg
	) throws Exception {
		assertThat(logoutJwt.getHeader().getAlgorithm()).isEqualTo(expectedAlg);
		assertThat(logoutJwt.getHeader().getType()).isNotNull();
		assertThat(logoutJwt.getHeader().getType().getType()).isEqualTo(BackChannelLogoutTokenService.LOGOUT_TOKEN_TYPE);
		assertThat(logoutJwt.getHeader().getKeyID()).isNotBlank();

		JWKSet jwkSet = fetchJwks(realmSlug);
		JWK matchingKey = jwkSet.getKeyByKeyId(logoutJwt.getHeader().getKeyID());
		assertThat(matchingKey).as("JWKS must contain signing key for kid").isNotNull();
		if (expectedAlg.equals(JWSAlgorithm.RS256)) {
			assertThat(logoutJwt.verify(new RSASSAVerifier((RSAKey) matchingKey))).isTrue();
		}
		else if (expectedAlg.equals(JWSAlgorithm.ES256)) {
			assertThat(logoutJwt.verify(new ECDSAVerifier((ECKey) matchingKey))).isTrue();
		}
		else if (expectedAlg.equals(JWSAlgorithm.EdDSA)) {
			assertThat(Ed25519JcaSupport.verify(
					(OctetKeyPair) matchingKey,
					logoutJwt.getSigningInput(),
					logoutJwt.getSignature().decode()
			)).isTrue();
		}

		JWTClaimsSet claims = logoutJwt.getJWTClaimsSet();
		assertThat(claims.getIssuer()).isEqualTo(expectedIssuer);
		assertThat(claims.getAudience()).containsExactly(expectedClientId);
		assertThat(claims.getSubject()).isEqualTo(expectedSubject);
		assertThat(claims.getStringClaim("sid")).isEqualTo(expectedSid);
		assertThat(claims.getJWTID()).isNotBlank();
		assertThat(claims.getIssueTime()).isNotNull();
		assertThat(claims.getExpirationTime()).isNotNull();
		long ttlSeconds = claims.getExpirationTime().toInstant().getEpochSecond()
				- claims.getIssueTime().toInstant().getEpochSecond();
		assertThat(ttlSeconds).isBetween(30L, 600L);

		@SuppressWarnings("unchecked")
		Map<String, Object> events = (Map<String, Object>) claims.getClaim("events");
		assertThat(events).containsOnlyKeys(BackChannelLogoutTokenService.BACKCHANNEL_LOGOUT_EVENT);
		assertThat(events.get(BackChannelLogoutTokenService.BACKCHANNEL_LOGOUT_EVENT)).isEqualTo(Map.of());

		// Strictly forbidden ID token claims MUST NOT exist in logout_token
		assertThat(claims.getClaim("nonce")).isNull();
		assertThat(claims.getClaim("at_hash")).isNull();
		assertThat(claims.getClaim("c_hash")).isNull();
		assertThat(claims.getClaim("auth_time")).isNull();
	}

	private OAuth2ClientWithSecret createOidcClient(
			UUID realmId,
			String clientId,
			String backchannelLogoutUri,
			boolean sessionRequired
	) {
		return clientService.create(
				realmId,
				clientId,
				new OAuth2ClientSettings(
						clientId + " App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(
								OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
								OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
						),
						List.of(REDIRECT_URI),
						List.of(POST_LOGOUT_URI),
						List.of("openid", "profile"),
						true,
						false,
						false,
						900,
						2_592_000,
						OAuth2ApplicationType.REGULAR_WEB,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						false,
						false,
						backchannelLogoutUri,
						sessionRequired
				)
		);
	}

	private Cookie login(String realmName, String username, String password) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private String authorizeAndExchangeIdToken(
			String realmName,
			Cookie sessionCookie,
			OAuth2ClientWithSecret client,
			String nonce
	) throws Exception {
		Map<String, Object> tokenBody = authorizeAndExchangeTokens(realmName, sessionCookie, client, nonce);
		String idToken = (String) tokenBody.get("id_token");
		assertThat(idToken).isNotBlank();
		return idToken;
	}

	private Map<String, Object> authorizeAndExchangeTokens(
			String realmName,
			Cookie sessionCookie,
			OAuth2ClientWithSecret client,
			String nonce
	) throws Exception {
		String verifier = "bcl-pkce-verifier-" + UUID.randomUUID() + "-0123456789";
		String challenge = s256Challenge(verifier);
		var req = get("/realms/" + realmName + "/oauth2/authorize")
				.cookie(sessionCookie)
				.accept(MediaType.TEXT_HTML)
				.queryParam("response_type", "code")
				.queryParam("client_id", client.client().clientId())
				.queryParam("redirect_uri", REDIRECT_URI)
				.queryParam("scope", "openid profile")
				.queryParam("state", "st-" + UUID.randomUUID())
				.queryParam("code_challenge", challenge)
				.queryParam("code_challenge_method", "S256");
		if (nonce != null) {
			req.queryParam("nonce", nonce);
		}
		MvcResult authResult = mockMvc.perform(req)
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String location = authResult.getResponse().getRedirectedUrl();
		assertThat(location).startsWith(REDIRECT_URI);
		String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();

		MvcResult tokenResult = mockMvc.perform(post("/realms/" + realmName + "/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();

		return JSON_MAPPER.readValue(tokenResult.getResponse().getContentAsString(), MAP_TYPE);
	}

	private String obtainM2mToken(String realmSlug, String clientId, String secret) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(clientId, secret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> body = JSON_MAPPER.readValue(result.getResponse().getContentAsString(), MAP_TYPE);
		return (String) body.get("access_token");
	}

	private JWKSet fetchJwks(String realmName) throws Exception {
		MvcResult result = mockMvc.perform(get("/realms/{realm}/oauth2/jwks", realmName))
				.andExpect(status().isOk())
				.andReturn();
		return JWKSet.parse(result.getResponse().getContentAsString());
	}

	private static String s256Challenge(String verifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
	}

	private static String extractLogoutTokenParam(String formBody) {
		for (String pair : formBody.split("&")) {
			String[] kv = pair.split("=", 2);
			if (kv.length == 2 && "logout_token".equals(kv[0])) {
				return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
			}
		}
		return "";
	}

	private static SignedJWT parseJwtUnchecked(CapturedLogoutPost post) {
		try {
			return SignedJWT.parse(post.logoutToken());
		}
		catch (Exception ex) {
			throw new AssertionError("Failed to parse logout_token JWT", ex);
		}
	}

	private static String getClaimString(SignedJWT jwt, String claimName) {
		try {
			return jwt.getJWTClaimsSet().getStringClaim(claimName);
		}
		catch (Exception ex) {
			throw new AssertionError(ex);
		}
	}

	private static void awaitCondition(java.util.function.BooleanSupplier condition, long timeoutMs)
			throws InterruptedException {
		long deadline = System.currentTimeMillis() + timeoutMs;
		while (System.currentTimeMillis() < deadline) {
			if (condition.getAsBoolean()) {
				return;
			}
			Thread.sleep(50);
		}
		assertThat(condition.getAsBoolean()).as("Condition not met within " + timeoutMs + " ms").isTrue();
	}

	private record CapturedLogoutPost(
			String path,
			String method,
			String contentType,
			String rawBody,
			String logoutToken
	) {
	}

}
