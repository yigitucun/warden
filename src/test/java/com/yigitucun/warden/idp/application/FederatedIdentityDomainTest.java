package com.yigitucun.warden.idp.application;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class FederatedIdentityDomainTest {

	@Test
	void sanitizesExternalUsernamesToValidWardenFormat() {
		assertThat(FederatedIdentityService.sanitizeUsername("Alice.Smith"))
				.isEqualTo("alice.smith");
		assertThat(FederatedIdentityService.sanitizeUsername("---octo_cat---"))
				.isEqualTo("octo_cat");
		assertThat(FederatedIdentityService.sanitizeUsername("john+tag@example.com"))
				.isEqualTo("john-tag-example.com");
		assertThat(FederatedIdentityService.sanitizeUsername("...___---"))
				.isEmpty();
	}

	@Test
	void redactsSecretsStateAndNonceFromToString() {
		String sensitiveSecret = "top-secret-client-secret-value";
		IdentityProvider provider = new IdentityProvider(
				UUID.randomUUID(),
				UUID.randomUUID(),
				IdentityProviderType.GOOGLE,
				"google",
				"Google",
				true,
				"google-client-123",
				sensitiveSecret,
				"openid email profile",
				true,
				Instant.now(),
				Instant.now()
		);
		assertThat(provider.toString())
				.contains("[REDACTED]")
				.doesNotContain(sensitiveSecret);

		String secretState = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("random-state-value-12345".getBytes(StandardCharsets.UTF_8));
		String secretNonce = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("random-nonce-value-67890".getBytes(StandardCharsets.UTF_8));
		String secretVerifier = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("random-pkce-verifier-value-99999".getBytes(StandardCharsets.UTF_8));
		BrokerAuthorizationRequest authReq = new BrokerAuthorizationRequest(
				UUID.randomUUID(),
				provider.id(),
				"google",
				secretState,
				secretNonce,
				secretVerifier,
				"http://localhost/realms/acme/broker/google/callback",
				Instant.now()
		);
		assertThat(authReq.toString())
				.contains("state=[REDACTED]")
				.contains("nonce=[REDACTED]")
				.contains("codeVerifier=[REDACTED]")
				.doesNotContain(secretState)
				.doesNotContain(secretNonce)
				.doesNotContain(secretVerifier);
	}

	@Test
	void parsesSupportedProviderTypesByNameAndAlias() {
		assertThat(IdentityProviderType.parseType("GOOGLE")).isEqualTo(IdentityProviderType.GOOGLE);
		assertThat(IdentityProviderType.parseType("google")).isEqualTo(IdentityProviderType.GOOGLE);
		assertThat(IdentityProviderType.parseType("GITHUB")).isEqualTo(IdentityProviderType.GITHUB);
		assertThat(IdentityProviderType.parseType("github")).isEqualTo(IdentityProviderType.GITHUB);
		assertThat(IdentityProviderType.fromAlias("google")).contains(IdentityProviderType.GOOGLE);
		assertThat(IdentityProviderType.fromAlias("github")).contains(IdentityProviderType.GITHUB);
		assertThat(IdentityProviderType.fromAlias("linkedin")).contains(IdentityProviderType.LINKEDIN);
		assertThat(IdentityProviderType.fromAlias("facebook")).contains(IdentityProviderType.FACEBOOK);
		assertThat(IdentityProviderType.fromAlias("x")).contains(IdentityProviderType.X);
		assertThat(IdentityProviderType.fromAlias("unknown")).isEmpty();
	}

}
