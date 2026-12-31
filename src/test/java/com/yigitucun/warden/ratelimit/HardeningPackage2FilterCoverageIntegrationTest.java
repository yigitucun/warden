package com.yigitucun.warden.ratelimit;

import java.time.Instant;
import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.domain.IpBlockSource;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityIpBlockRepository;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimTokenCreated;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimConstants;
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
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"warden.rate-limit.enabled=true",
		"warden.rate-limit.auth.capacity=2",
		"warden.rate-limit.auth.window=60s",
		"warden.rate-limit.token.capacity=2",
		"warden.rate-limit.token.window=60s",
		"warden.rate-limit.admin-api.capacity=2",
		"warden.rate-limit.admin-api.window=60s"
})
class HardeningPackage2FilterCoverageIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private ScimTokenService scimTokenService;

	@Autowired
	private SecurityIpBlockRepository ipBlockRepository;

	@Autowired
	private RateLimiter rateLimiter;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private ScimTokenCreated scimToken;

	@BeforeEach
	void setUp() {
		this.rateLimiter.clear();
		cleanup();
		this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("pkg2-filters", "Pkg2 Filters");
		this.acmeRealm = this.realmService.updateSelfServiceAndEmailAuthSettings(
				this.acmeRealm.id(), true, false, true, true, true, true, true);
		this.acmeRealm = this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		this.scimToken = this.scimTokenService.createToken(
				this.acmeRealm.id(), null, "pkg2-scim", null, "test-admin");
	}

	@AfterEach
	void tearDown() {
		this.rateLimiter.clear();
		cleanup();
	}

	@Test
	void blockedIpIsRejectedOnScimAndAllHardenedAuthEndpoints() throws Exception {
		String blockedIp = "203.0.113.55";
		this.ipBlockRepository.upsert(new SecurityIpBlock(
				null,
				this.acmeRealm.id(),
				blockedIp,
				"Manual test block",
				"IP_THROTTLE_BLOCK",
				IpBlockSource.MANUAL,
				Instant.now().plusSeconds(900),
				"admin",
				Instant.now()
		));

		// SCIM GET endpoint (even with valid bearer token!) returns RFC 7644 SCIM 429 + Retry-After
		this.mockMvc.perform(get("/realms/pkg2-filters/scim/v2/Users")
						.with(remoteAddr(blockedIp))
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.scimToken.rawToken()))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(ScimConstants.SCIM_MEDIA_TYPE_VALUE))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_ERROR))
				.andExpect(jsonPath("$.status").value("429"));

		// Every hardened auth / discovery / passwordless / WebAuthn MFA / org / waitlist / verification endpoint is blocked
		List<String> protectedPostPaths = List.of(
				"/realms/pkg2-filters/login/discover",
				"/realms/pkg2-filters/login/email",
				"/realms/pkg2-filters/login/email/verify",
				"/realms/pkg2-filters/login/email/resend",
				"/realms/pkg2-filters/login/magic",
				"/realms/pkg2-filters/login/mfa/webauthn/options",
				"/realms/pkg2-filters/login/mfa/webauthn/verify",
				"/realms/pkg2-filters/login/organization",
				"/realms/pkg2-filters/waitlist",
				"/realms/pkg2-filters/verify-email/code",
				"/realms/pkg2-filters/resend-verification"
		);
		for (String path : protectedPostPaths) {
			this.rateLimiter.clear();
			this.mockMvc.perform(post(path)
							.with(remoteAddr(blockedIp))
							.with(csrf())
							.accept(MediaType.APPLICATION_JSON))
					.andExpect(status().isTooManyRequests())
					.andExpect(header().exists(HttpHeaders.RETRY_AFTER));
		}
	}

	@Test
	void rateLimitingEnforcesLimitsOnScimWebAuthnMfaAndOrganizationEndpoints() throws Exception {
		// 1. SCIM rate limiting (uses admin_api bucket, capacity=2 -> 3rd request returns 429 SCIM error)
		String scimIp = "198.51.100.81";
		for (int i = 0; i < 2; i++) {
			this.mockMvc.perform(get("/realms/pkg2-filters/scim/v2/Users")
							.with(remoteAddr(scimIp))
							.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.scimToken.rawToken()))
					.andExpect(status().isOk());
		}
		this.mockMvc.perform(get("/realms/pkg2-filters/scim/v2/Users")
						.with(remoteAddr(scimIp))
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.scimToken.rawToken()))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(ScimConstants.SCIM_MEDIA_TYPE_VALUE))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_ERROR))
				.andExpect(jsonPath("$.status").value("429"));

		// 2. WebAuthn MFA options & verify share auth bucket (capacity=2 -> 3rd request returns 429)
		String mfaIp = "198.51.100.82";
		this.mockMvc.perform(post("/realms/pkg2-filters/login/mfa/webauthn/options")
						.with(remoteAddr(mfaIp))
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON))
				.andExpect(status().isUnauthorized());
		this.mockMvc.perform(post("/realms/pkg2-filters/login/mfa/webauthn/verify")
						.with(remoteAddr(mfaIp))
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON))
				.andExpect(status().isUnauthorized());
		this.mockMvc.perform(post("/realms/pkg2-filters/login/mfa/webauthn/options")
						.with(remoteAddr(mfaIp))
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER));

		// 3. Organization discovery POST enforces auth rate-limit bucket (capacity=2 -> 3rd request returns 429)
		String orgIp = "198.51.100.83";
		for (int i = 0; i < 2; i++) {
			this.mockMvc.perform(post("/realms/pkg2-filters/login/organization")
							.with(remoteAddr(orgIp))
							.with(csrf())
							.param("identifier", "unknown-org"))
					.andExpect(status().isOk());
		}
		this.mockMvc.perform(post("/realms/pkg2-filters/login/organization")
						.with(remoteAddr(orgIp))
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("identifier", "unknown-org"))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER));
	}

	private static RequestPostProcessor remoteAddr(String ip) {
		return request -> {
			request.setRemoteAddr(ip);
			return request;
		};
	}

	private void cleanup() {
		this.jdbcClient.sql("DELETE FROM security_ip_blocks").update();
		this.jdbcClient.sql("DELETE FROM security_metric_buckets").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM scim_tokens").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM realm_attack_protection WHERE realm_id = :id")
						.param("id", realm.id()).update();
				this.realmService.delete(realm.id());
			}
		}
	}

}
