package com.yigitucun.warden.config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.infrastructure.RealmSmtpSettingsRepository;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutProperties;
import com.yigitucun.warden.ratelimit.infrastructure.WardenRateLimitProperties;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.webhook.application.WebhookProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

class ConfigEnvParityTest {

	@Test
	void applicationYamlBindsAllEightHardenedWardenEnvVarsAndDefaults() throws Exception {
		YamlPropertySourceLoader loader = new YamlPropertySourceLoader();
		List<PropertySource<?>> yamlSources = loader.load("application", new ClassPathResource("application.yaml"));

		// 1. Verify defaults without env overrides
		StandardEnvironment defaultEnv = new StandardEnvironment();
		for (PropertySource<?> source : yamlSources) {
			defaultEnv.getPropertySources().addLast(source);
		}
		Binder defaultBinder = Binder.get(defaultEnv);
		WebhookProperties defaultWebhooks = defaultBinder.bind("warden.webhooks", WebhookProperties.class).get();
		BackChannelLogoutProperties defaultBcl = defaultBinder
				.bind("warden.oidc.backchannel-logout", BackChannelLogoutProperties.class).get();
		WardenRateLimitProperties defaultRateLimit = defaultBinder
				.bind("warden.rate-limit", WardenRateLimitProperties.class).get();

		assertThat(defaultWebhooks.getBatchSize()).isEqualTo(10);
		assertThat(defaultWebhooks.getMaxConcurrency()).isEqualTo(8);
		assertThat(defaultBcl.getBatchSize()).isEqualTo(10);
		assertThat(defaultBcl.getMaxConcurrency()).isEqualTo(8);
		assertThat(defaultRateLimit.getAdminApi().getCapacity()).isEqualTo(120L);
		assertThat(defaultRateLimit.getAdminApi().getWindow()).isEqualTo(Duration.ofSeconds(60));
		assertThat(defaultEnv.getProperty("warden.idp.allow-insecure-targets", Boolean.class)).isFalse();
		assertThat(defaultEnv.getProperty("warden.email.allow-insecure-targets", Boolean.class)).isFalse();

		// 2. Verify explicit WARDEN_* env vars override every single property cleanly
		StandardEnvironment overriddenEnv = new StandardEnvironment();
		overriddenEnv.getPropertySources().addFirst(new MapPropertySource("test-env", Map.of(
				"WARDEN_WEBHOOKS_BATCH_SIZE", "25",
				"WARDEN_WEBHOOKS_MAX_CONCURRENCY", "12",
				"WARDEN_OIDC_BACKCHANNEL_LOGOUT_BATCH_SIZE", "30",
				"WARDEN_OIDC_BACKCHANNEL_LOGOUT_MAX_CONCURRENCY", "16",
				"WARDEN_RATE_LIMIT_ADMIN_API_CAPACITY", "240",
				"WARDEN_RATE_LIMIT_ADMIN_API_WINDOW", "120s",
				"WARDEN_IDP_ALLOW_INSECURE_TARGETS", "true",
				"WARDEN_EMAIL_ALLOW_INSECURE_TARGETS", "true"
		)));
		for (PropertySource<?> source : yamlSources) {
			overriddenEnv.getPropertySources().addLast(source);
		}

		Binder overriddenBinder = Binder.get(overriddenEnv);
		WebhookProperties customWebhooks = overriddenBinder.bind("warden.webhooks", WebhookProperties.class).get();
		BackChannelLogoutProperties customBcl = overriddenBinder
				.bind("warden.oidc.backchannel-logout", BackChannelLogoutProperties.class).get();
		WardenRateLimitProperties customRateLimit = overriddenBinder
				.bind("warden.rate-limit", WardenRateLimitProperties.class).get();

		assertThat(customWebhooks.getBatchSize()).isEqualTo(25);
		assertThat(customWebhooks.getMaxConcurrency()).isEqualTo(12);
		assertThat(customBcl.getBatchSize()).isEqualTo(30);
		assertThat(customBcl.getMaxConcurrency()).isEqualTo(16);
		assertThat(customRateLimit.getAdminApi().getCapacity()).isEqualTo(240L);
		assertThat(customRateLimit.getAdminApi().getWindow()).isEqualTo(Duration.ofSeconds(120));
		assertThat(overriddenEnv.getProperty("warden.idp.allow-insecure-targets", Boolean.class)).isTrue();
		assertThat(overriddenEnv.getProperty("warden.email.allow-insecure-targets", Boolean.class)).isTrue();
	}

	@Test
	void composeYamlSupportsDockerSecretFileDeploymentsAndEnvExampleDocumentsParityVars() throws Exception {
		String compose = Files.readString(Path.of("compose.yaml"));
		assertThat(compose)
				.doesNotContain("${WARDEN_SECURITY_MASTER_KEY:?")
				.contains("WARDEN_SECURITY_MASTER_KEY: ${WARDEN_SECURITY_MASTER_KEY:-}")
				.contains("WARDEN_SECURITY_MASTER_KEY_FILE: ${WARDEN_SECURITY_MASTER_KEY_FILE:-}")
				.contains("WARDEN_SECURITY_PREVIOUS_MASTER_KEYS_FILE: ${WARDEN_SECURITY_PREVIOUS_MASTER_KEYS_FILE:-}");

		String envExample = Files.readString(Path.of(".env.example"));
		assertThat(envExample)
				.contains("WARDEN_DB_PASSWORD=")
				.contains("WARDEN_EMAIL_ALLOW_INSECURE_TARGETS=false")
				.doesNotContain("SPRING_PROFILES_ACTIVE=prod");
	}

	@Test
	void pendingMfaAuthenticationRoundTripsThroughJavaSerialization() throws Exception {
		PendingMfaAuthentication original = PendingMfaAuthentication.create(
				UUID.randomUUID(),
				"acme",
				UUID.randomUUID(),
				"alice",
				Instant.parse("2026-12-31T12:00:00Z"),
				PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_NON_UV,
				"cred-base64url-id"
		);

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
			oos.writeObject(original);
		}
		PendingMfaAuthentication restored;
		try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
			restored = (PendingMfaAuthentication) ois.readObject();
		}

		assertThat(restored.realmId()).isEqualTo(original.realmId());
		assertThat(restored.userId()).isEqualTo(original.userId());
		assertThat(restored.primaryAuthMethod()).isEqualTo(PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_NON_UV);
		assertThat(restored.primaryCredentialId()).isEqualTo("cred-base64url-id");
		assertThat(restored.isPasskeyPrimaryWithoutUv()).isTrue();
		assertThat(restored.isEmailFactorAllowed()).isTrue();
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"127.0.0.1",
			"localhost",
			"169.254.169.254",
			"10.0.0.1",
			"172.16.0.1",
			"192.168.1.5",
			"fc00::1",
			"smtp.internal",
			"smtp.local"
	})
	void realmSmtpServiceRejectsBlockedCustomSmtpHostsByDefault(String blockedHost) {
		RealmSmtpService service = new RealmSmtpService(
				mock(RealmSmtpSettingsRepository.class),
				mock(RealmService.class),
				mock(KeyEncryptionService.class)
		);

		assertThatThrownBy(() -> service.saveSettings(
				UUID.randomUUID(),
				true,
				blockedHost,
				587,
				"mailer",
				"secret",
				"noreply@example.com",
				"Warden",
				true,
				false
		)).isInstanceOf(IllegalArgumentException.class);
	}

}
