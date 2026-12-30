package com.yigitucun.warden.idp.application;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AccountLinkingDomainTest {

	@Test
	void parsesAccountLinkingModeWithSafeDefault() {
		assertThat(AccountLinkingMode.parse(null)).isEqualTo(AccountLinkingMode.MANUAL_ONLY);
		assertThat(AccountLinkingMode.parse("")).isEqualTo(AccountLinkingMode.MANUAL_ONLY);
		assertThat(AccountLinkingMode.parse("manual_only")).isEqualTo(AccountLinkingMode.MANUAL_ONLY);
		assertThat(AccountLinkingMode.parse("manual-only")).isEqualTo(AccountLinkingMode.MANUAL_ONLY);
		assertThat(AccountLinkingMode.parse("VERIFIED_EMAIL_AUTO")).isEqualTo(AccountLinkingMode.VERIFIED_EMAIL_AUTO);
		assertThat(AccountLinkingMode.parse("verified-email-auto")).isEqualTo(AccountLinkingMode.VERIFIED_EMAIL_AUTO);
		assertThatThrownBy(() -> AccountLinkingMode.parse("ALWAYS_AUTO"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("Invalid account linking mode");
	}

	@Test
	void buildsLinkBrokerRequestWithIntentAndRedactsSecrets() {
		UUID realmId = UUID.randomUUID();
		UUID providerId = UUID.randomUUID();
		UUID userId = UUID.randomUUID();
		String secretState = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("link-state-secret-123".getBytes(StandardCharsets.UTF_8));
		String secretNonce = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("link-nonce-secret-456".getBytes(StandardCharsets.UTF_8));
		String secretVerifier = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("link-verifier-secret-789".getBytes(StandardCharsets.UTF_8));

		BrokerAuthorizationRequest linkReq = BrokerAuthorizationRequest.forLink(
				realmId,
				providerId,
				"google",
				secretState,
				secretNonce,
				secretVerifier,
				"http://localhost/realms/acme/broker/google/callback",
				Instant.now(),
				userId
		);

		assertThat(linkReq.isLink()).isTrue();
		assertThat(linkReq.intent()).isEqualTo(BrokerAuthorizationRequest.Intent.LINK);
		assertThat(linkReq.linkingUserId()).isEqualTo(userId);
		assertThat(linkReq.toString())
				.contains("intent=LINK")
				.contains("state=[REDACTED]")
				.contains("nonce=[REDACTED]")
				.contains("codeVerifier=[REDACTED]")
				.doesNotContain(secretState)
				.doesNotContain(secretNonce)
				.doesNotContain(secretVerifier);

		assertThatThrownBy(() -> BrokerAuthorizationRequest.forLink(
				realmId, providerId, "google", secretState, secretNonce, secretVerifier,
				"http://localhost/realms/acme/broker/google/callback", Instant.now(), null
		)).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void preservesLegacyFederatedIdentityConstructorDefaults() {
		Instant now = Instant.now();
		FederatedIdentity link = new FederatedIdentity(
				UUID.randomUUID(),
				UUID.randomUUID(),
				UUID.randomUUID(),
				UUID.randomUUID(),
				"ext-123",
				"alice@acme.test",
				now
		);
		assertThat(link.externalUsername()).isNull();
		assertThat(link.createdAt()).isEqualTo(now);
		assertThat(link.lastUsedAt()).isEqualTo(now);
	}

}
