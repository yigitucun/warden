package com.yigitucun.warden.ratelimit;

import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocaleConfiguration;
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
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"warden.rate-limit.enabled=true",
		"warden.rate-limit.auth.capacity=3",
		"warden.rate-limit.auth.window=60s",
		"warden.rate-limit.token.capacity=4",
		"warden.rate-limit.token.window=60s",
		"warden.rate-limit.admin-api.capacity=3",
		"warden.rate-limit.admin-api.window=60s"
})
class RateLimitingIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";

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
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private OAuth2ClientWithSecret acmeServiceClient;

	@BeforeEach
	void setUp() {
		realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		acmeRealm = realmService.create("acme", "Acme Corp");
		realmService.updateSelfServiceSettings(acmeRealm.id(), true, false, true);

		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), USER_PASSWORD);

		acmeServiceClient = clientService.create(
				acmeRealm.id(),
				"acme-service",
				new OAuth2ClientSettings(
						"Acme Service Client",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						900,
						2_592_000
				)
		);
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jwkKeyRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				clientService.findAllByRealm(realm.id())
						.forEach(client -> clientService.delete(realm.id(), client.id()));
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void authPostReturnsLocalizedHtml429WithRetryAfterAndCspWhenBrowserExceedsLimit() throws Exception {
		String clientIp = "198.51.100.10";

		for (int i = 0; i < 3; i++) {
			mockMvc.perform(post("/realms/acme/login")
							.with(remoteAddr(clientIp))
							.with(csrf())
							.accept(MediaType.TEXT_HTML)
							.param("username", "alice")
							.param("password", "wrong-password"))
					.andExpect(status().is3xxRedirection());
		}

		// 4th browser POST is rejected with 429 HTML + Retry-After + CSP
		MvcResult blockedEn = mockMvc.perform(post("/realms/acme/login")
						.with(remoteAddr(clientIp))
						.with(csrf())
						.accept(MediaType.TEXT_HTML)
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("X-Frame-Options", "DENY"))
				.andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
				.andExpect(content().string(containsString("429")))
				.andExpect(content().string(containsString("Too many requests")))
				.andExpect(content().string(containsString("href=\"/realms/acme/login\"")))
				.andExpect(content().string(containsString("/realms/acme/branding/theme.css")))
				.andExpect(content().string(containsString("wb-auth-page")))
				.andExpect(content().string(not(containsString("href=\"/admin\""))))
				.andReturn();

		long retryAfter = Long.parseLong(blockedEn.getResponse().getHeader(HttpHeaders.RETRY_AFTER));
		assertThat(retryAfter).isBetween(1L, 60L);

		// Turkish locale renders localized 429 error page
		mockMvc.perform(post("/realms/acme/forgot-password")
						.with(remoteAddr(clientIp))
						.with(csrf())
						.cookie(new Cookie(WardenLocaleConfiguration.LANGUAGE_COOKIE_NAME, "tr"))
						.accept(MediaType.TEXT_HTML)
						.param("email", "alice@acme.test"))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
				.andExpect(content().string(containsString("Çok fazla istek")));

		// API / JSON Accept on auth endpoint returns standard non-OAuth2 JSON 429
		mockMvc.perform(post("/realms/acme/register")
						.with(remoteAddr(clientIp))
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.status").value(429))
				.andExpect(jsonPath("$.error").value("Too Many Requests"))
				.andExpect(jsonPath("$.message").value("Too many requests. Please try again later."));
	}

	@Test
	void oauth2TokenEndpointsReturnOAuth2Json429WithRetryAfterAfterExceedingTokenLimit() throws Exception {
		String clientIp = "198.51.100.20";

		for (int i = 0; i < 4; i++) {
			mockMvc.perform(post("/realms/acme/oauth2/token")
							.with(remoteAddr(clientIp))
							.with(httpBasic("acme-service", acmeServiceClient.rawClientSecret()))
							.contentType(MediaType.APPLICATION_FORM_URLENCODED)
							.param("grant_type", "client_credentials")
							.param("scope", "api.read"))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.access_token").isNotEmpty());
		}

		// 5th token POST returns RFC-style OAuth2 JSON error with 429 + Retry-After
		MvcResult blockedToken = mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(remoteAddr(clientIp))
						.with(httpBasic("acme-service", acmeServiceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.error").value("too_many_requests"))
				.andExpect(jsonPath("$.error_description").value("Too many requests. Please try again later."))
				.andReturn();

		long retryAfter = Long.parseLong(blockedToken.getResponse().getHeader(HttpHeaders.RETRY_AFTER));
		assertThat(retryAfter).isBetween(1L, 60L);

		// Introspection and revocation share the 'token' bucket and return the same OAuth2 JSON 429
		mockMvc.perform(post("/realms/acme/oauth2/introspect")
						.with(remoteAddr(clientIp))
						.with(httpBasic("acme-service", acmeServiceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("token", "dummy"))
				.andExpect(status().isTooManyRequests())
				.andExpect(jsonPath("$.error").value("too_many_requests"));

		mockMvc.perform(post("/realms/acme/oauth2/revoke")
						.with(remoteAddr(clientIp))
						.with(httpBasic("acme-service", acmeServiceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("token", "dummy"))
				.andExpect(status().isTooManyRequests())
				.andExpect(jsonPath("$.error").value("too_many_requests"));
	}

	@Test
	void getDiscoveryJwksLoginPageHealthAndStaticAssetsAreNeverRateLimited() throws Exception {
		String clientIp = "198.51.100.30";

		// Exhaust both auth and token buckets for this IP
		for (int i = 0; i < 4; i++) {
			mockMvc.perform(post("/realms/acme/login")
					.with(remoteAddr(clientIp))
					.with(csrf())
					.param("username", "alice")
					.param("password", "wrong"));
		}
		for (int i = 0; i < 5; i++) {
			mockMvc.perform(post("/realms/acme/oauth2/token")
					.with(remoteAddr(clientIp))
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.param("grant_type", "client_credentials"));
		}

		// Read-only GET endpoints and static assets remain completely unaffected for the same IP
		for (int i = 0; i < 10; i++) {
			mockMvc.perform(get("/realms/acme/.well-known/openid-configuration").with(remoteAddr(clientIp)))
					.andExpect(status().isOk());
			mockMvc.perform(get("/realms/acme/oauth2/jwks").with(remoteAddr(clientIp)))
					.andExpect(status().isOk());
			mockMvc.perform(get("/realms/acme/login").with(remoteAddr(clientIp)))
					.andExpect(status().isOk());
			mockMvc.perform(get("/css/main.css").with(remoteAddr(clientIp)))
					.andExpect(status().isOk());
			mockMvc.perform(get("/js/theme.js").with(remoteAddr(clientIp)))
					.andExpect(status().isOk());
			mockMvc.perform(get("/images/favicon.svg").with(remoteAddr(clientIp)))
					.andExpect(status().isOk());
			mockMvc.perform(get("/actuator/health").with(remoteAddr(clientIp)))
					.andExpect(status().isOk());
		}
	}

	@Test
	void repeatedBlockedRequestsEmitOnlySingleAuditLogPerWindowAndIgnoreSpoofedForwardHeaders() throws Exception {
		String attackerIp = "198.51.100.40";
		String leakedAttemptSecret = "SuperSecretAttemptPassword123!";

		// 3 allowed + 12 blocked requests from the same remoteAddr while rotating spoofed headers
		for (int i = 0; i < 15; i++) {
			MvcResult result = mockMvc.perform(post("/realms/acme/login")
							.with(remoteAddr(attackerIp))
							.header("X-Forwarded-For", "203.0.113." + (i + 1))
							.header("X-Real-IP", "203.0.113." + (i + 100))
							.header(HttpHeaders.USER_AGENT, "FloodBot/1.0")
							.with(csrf())
							.accept(MediaType.TEXT_HTML)
							.param("username", "alice")
							.param("password", leakedAttemptSecret))
					.andReturn();

			if (i < 3) {
				assertThat(result.getResponse().getStatus()).isEqualTo(302);
			}
			else {
				assertThat(result.getResponse().getStatus()).isEqualTo(429);
				assertThat(result.getResponse().getContentAsString()).doesNotContain(leakedAttemptSecret);
			}
		}

		// Despite 12 blocked requests, only 1 RATE_LIMIT_EXCEEDED audit row is written to PostgreSQL
		List<AuditLog> rateLimitLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.RATE_LIMIT_EXCEEDED.name(), 0, 50)
				.items();

		assertThat(rateLimitLogs).hasSize(1);
		AuditLog auditEntry = rateLimitLogs.getFirst();
		assertThat(auditEntry.realmId()).isEqualTo(acmeRealm.id());
		assertThat(auditEntry.ipAddress()).isEqualTo(attackerIp);
		assertThat(auditEntry.targetType()).isEqualTo("RATE_LIMIT");
		assertThat(auditEntry.targetId()).isEqualTo("auth");
		assertThat(auditEntry.details()).contains("bucket=auth").contains("/realms/acme/login");
		assertThat(auditEntry.details()).doesNotContain(leakedAttemptSecret);

		// Also confirm LOGIN_FAILURE was only recorded for the 3 allowed requests (filter short-circuits before auth)
		List<AuditLog> failureLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.LOGIN_FAILURE.name(), 0, 50)
				.items();
		assertThat(failureLogs).hasSize(3);
	}

	@Test
	void adminApiReturnsProblemDetail429WithRetryAfterWhenLimitExceeded() throws Exception {
		String clientIp = "198.51.100.55";

		// 3 requests allowed (GET and POST both count against admin-api bucket)
		for (int i = 0; i < 3; i++) {
			mockMvc.perform(get("/api/v1/realms/acme").with(remoteAddr(clientIp)))
					.andExpect(status().isUnauthorized());
		}

		// 4th request returns 429 ProblemDetail with Retry-After
		MvcResult blocked = mockMvc.perform(get("/api/v1/realms/acme").with(remoteAddr(clientIp)))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.status").value(429))
				.andExpect(jsonPath("$.title").value("Too Many Requests"))
				.andReturn();

		long retryAfter = Long.parseLong(blocked.getResponse().getHeader(HttpHeaders.RETRY_AFTER));
		assertThat(retryAfter).isBetween(1L, 60L);
	}

	@Test
	void homeRealmDiscoveryPostIsEnforcedByAuthBucketRateLimit() throws Exception {
		realmService.updateHomeRealmDiscoveryEnabled(acmeRealm.id(), true);
		String clientIp = "198.51.100.77";

		for (int i = 0; i < 3; i++) {
			mockMvc.perform(post("/realms/acme/login/discover")
							.with(remoteAddr(clientIp))
							.with(csrf())
							.accept(MediaType.TEXT_HTML)
							.param("identifier", "user" + i + "@unknown.test"))
					.andExpect(status().is3xxRedirection());
		}

		mockMvc.perform(post("/realms/acme/login/discover")
						.with(remoteAddr(clientIp))
						.with(csrf())
						.accept(MediaType.TEXT_HTML)
						.param("identifier", "blocked@unknown.test"))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER));

		List<AuditLog> rateLimitLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.RATE_LIMIT_EXCEEDED.name(), 0, 50)
				.items();
		assertThat(rateLimitLogs)
				.anyMatch(entry -> entry.details() != null
						&& entry.details().contains("bucket=auth")
						&& entry.details().contains("/realms/acme/login/discover"));
	}

	private static RequestPostProcessor remoteAddr(String ip) {
		return request -> {
			request.setRemoteAddr(ip);
			return request;
		};
	}

}
