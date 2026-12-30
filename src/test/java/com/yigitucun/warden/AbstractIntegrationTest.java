package com.yigitucun.warden;

import java.security.SecureRandom;
import java.util.Base64;

import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService;
import com.yigitucun.warden.attackprotection.application.SecurityIpBlockService;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.forwardauth.application.ForwardAuthIdentityService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpTracker;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.webhook.application.RealmWebhookCache;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;

@SpringBootTest
@ActiveProfiles("test")
public abstract class AbstractIntegrationTest {

	private static final String TEST_MASTER_KEY = generateTestMasterKey();

	@ServiceConnection
	static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine");

	static {
		POSTGRES.start();
	}

	@DynamicPropertySource
	static void registerTestMasterKey(DynamicPropertyRegistry registry) {
		registry.add("warden.security.master-key", () -> TEST_MASTER_KEY);
		registry.add("warden.security.master-key-file", () -> "");
	}

	private static String generateTestMasterKey() {
		byte[] key = new byte[32];
		new SecureRandom().nextBytes(key);
		return Base64.getEncoder().encodeToString(key);
	}

	@Autowired(required = false)
	private RealmService cachedRealmService;

	@Autowired(required = false)
	private RealmBrandingService cachedRealmBrandingService;

	@Autowired(required = false)
	private RealmForwardAuthService cachedRealmForwardAuthService;

	@Autowired(required = false)
	private JwkKeyService cachedJwkKeyService;

	@Autowired(required = false)
	private OAuth2ClientService cachedOAuth2ClientService;

	@Autowired(required = false)
	private IdentityProviderService cachedIdentityProviderService;

	@Autowired(required = false)
	private RealmSmtpService cachedRealmSmtpService;

	@Autowired(required = false)
	private ForwardAuthIdentityService cachedForwardAuthIdentityService;

	@Autowired(required = false)
	private RealmWebhookCache cachedRealmWebhookCache;

	@Autowired(required = false)
	private RateLimiter rateLimiter;

	@Autowired(required = false)
	private SuspiciousIpTracker suspiciousIpTracker;

	@Autowired(required = false)
	private AttackProtectionSettingsService cachedAttackProtectionSettingsService;

	@Autowired(required = false)
	private SecurityIpBlockService cachedSecurityIpBlockService;

	@Autowired(required = false)
	private BreachedPasswordService cachedBreachedPasswordService;

	@BeforeEach
	@AfterEach
	void clearApplicationCaches() {
		if (this.cachedRealmService != null) {
			this.cachedRealmService.clearCache();
		}
		if (this.cachedRealmBrandingService != null) {
			this.cachedRealmBrandingService.clearCache();
		}
		if (this.cachedRealmForwardAuthService != null) {
			this.cachedRealmForwardAuthService.clearCache();
		}
		if (this.cachedJwkKeyService != null) {
			this.cachedJwkKeyService.clearCache();
		}
		if (this.cachedOAuth2ClientService != null) {
			this.cachedOAuth2ClientService.clearCache();
		}
		if (this.cachedIdentityProviderService != null) {
			this.cachedIdentityProviderService.clearCache();
		}
		if (this.cachedRealmSmtpService != null) {
			this.cachedRealmSmtpService.clearCache();
		}
		if (this.cachedForwardAuthIdentityService != null) {
			this.cachedForwardAuthIdentityService.clearCache();
		}
		if (this.cachedRealmWebhookCache != null) {
			this.cachedRealmWebhookCache.clearCache();
		}
		if (this.rateLimiter != null) {
			this.rateLimiter.clear();
		}
		if (this.suspiciousIpTracker != null) {
			this.suspiciousIpTracker.clearAll();
		}
		if (this.cachedAttackProtectionSettingsService != null) {
			this.cachedAttackProtectionSettingsService.clearCache();
		}
		if (this.cachedSecurityIpBlockService != null) {
			this.cachedSecurityIpBlockService.clearCache();
		}
		if (this.cachedBreachedPasswordService != null) {
			this.cachedBreachedPasswordService.clearCache();
		}
	}

}
