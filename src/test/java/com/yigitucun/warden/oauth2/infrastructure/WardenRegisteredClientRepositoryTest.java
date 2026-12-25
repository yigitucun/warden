package com.yigitucun.warden.oauth2.infrastructure;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class WardenRegisteredClientRepositoryTest {

	private static final UUID REALM_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
	private static final UUID CLIENT_UUID = UUID.fromString("22222222-2222-2222-2222-222222222222");
	private static final Instant NOW = Instant.parse("2026-01-15T10:00:00Z");

	@Mock
	private OAuth2ClientService clientService;

	private WardenRegisteredClientRepository repository;
	private Realm realm;

	@BeforeEach
	void setUp() {
		this.repository = new WardenRegisteredClientRepository(this.clientService);
		Realm base = Realm.create("acme", "Acme", NOW);
		this.realm = new Realm(
				REALM_ID, base.name(), base.displayName(), base.enabled(),
				base.passwordMinLength(), base.passwordRequireUppercase(), base.passwordRequireLowercase(),
				base.passwordRequireDigit(), base.passwordRequireSpecial(), base.bruteForceEnabled(),
				base.maxLoginFailures(), base.lockoutDurationSeconds(), base.mfaRequired(),
				base.registrationEnabled(), base.emailVerificationRequired(), base.passwordResetEnabled(),
				base.passkeysEnabled(), base.requireNonVerifiableCallbackConfirmation(), NOW, NOW
		);
	}

	@Test
	void failsClosedWhenAuthorizationCodeClientHasNoRedirectUris() {
		OAuth2Client draft = new OAuth2Client(
				CLIENT_UUID, REALM_ID, "draft-spa", null, "Draft SPA",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
				List.of(),
				List.of(),
				List.of("openid", "profile"),
				true, false, false, 900, 3600, true,
				OAuth2ApplicationType.SPA, true, null, List.of(), null, null, null, null, null,
				null, null, null, null,
				NOW, NOW
		);
		when(this.clientService.findByClientId(REALM_ID, "draft-spa")).thenReturn(Optional.of(draft));
		when(this.clientService.findById(REALM_ID, CLIENT_UUID)).thenReturn(Optional.of(draft));

		assertThat(RealmContext.callWith(this.realm, () -> this.repository.findByClientId("draft-spa"))).isNull();
		assertThat(RealmContext.callWith(this.realm, () -> this.repository.findById(CLIENT_UUID.toString()))).isNull();
	}

	@Test
	void exposesAuthorizationCodeClientOnceRedirectUriIsConfigured() {
		OAuth2Client ready = new OAuth2Client(
				CLIENT_UUID, REALM_ID, "ready-spa", null, "Ready SPA",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
				List.of("https://spa.acme.test/callback"),
				List.of(),
				List.of("openid", "profile"),
				true, false, false, 900, 3600, true,
				OAuth2ApplicationType.SPA, true, null, List.of(), null, null, null, null, null,
				null, null, null, null,
				NOW, NOW
		);
		when(this.clientService.findByClientId(REALM_ID, "ready-spa")).thenReturn(Optional.of(ready));

		RegisteredClient registered = RealmContext.callWith(
				this.realm, () -> this.repository.findByClientId("ready-spa"));
		assertThat(registered).isNotNull();
		assertThat(registered.getAuthorizationGrantTypes())
				.contains(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
		assertThat(registered.getRedirectUris()).containsExactly("https://spa.acme.test/callback");
	}

	@Test
	void keepsClientCredentialsGrantActiveEvenWhenRedirectUrisAreEmpty() {
		OAuth2Client m2m = new OAuth2Client(
				CLIENT_UUID, REALM_ID, "m2m-worker", "{sha256}hash", "M2M Worker",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
				List.of(),
				List.of(),
				List.of(),
				false, false, false, 900, 3600, true,
				OAuth2ApplicationType.M2M, true, null, List.of(), null, null, null, null, null,
				null, null, null, null,
				NOW, NOW
		);
		when(this.clientService.findByClientId(REALM_ID, "m2m-worker")).thenReturn(Optional.of(m2m));

		RegisteredClient registered = RealmContext.callWith(
				this.realm, () -> this.repository.findByClientId("m2m-worker"));
		assertThat(registered).isNotNull();
		assertThat(registered.getAuthorizationGrantTypes())
				.containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS);
	}

	@Test
	void keepsClientCredentialsAndDeviceCodeActiveWhenAuthorizationCodeLacksRedirectUris() {
		OAuth2Client mixed = new OAuth2Client(
				CLIENT_UUID, REALM_ID, "mixed-client", "{sha256}hash", "Mixed Client",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(
						OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
						OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN,
						OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS,
						OAuth2ClientService.GRANT_TYPE_DEVICE_CODE
				),
				List.of(),
				List.of(),
				List.of("openid", "profile"),
				true, false, false, 900, 3600, true,
				OAuth2ApplicationType.GENERIC, true, null, List.of(), null, null, null, null, null,
				null, null, null, null,
				NOW, NOW
		);
		when(this.clientService.findByClientId(REALM_ID, "mixed-client")).thenReturn(Optional.of(mixed));

		RegisteredClient registered = RealmContext.callWith(
				this.realm, () -> this.repository.findByClientId("mixed-client"));
		assertThat(registered).isNotNull();
		assertThat(registered.getAuthorizationGrantTypes())
				.contains(
						AuthorizationGrantType.CLIENT_CREDENTIALS,
						AuthorizationGrantType.DEVICE_CODE,
						AuthorizationGrantType.REFRESH_TOKEN
				)
				.doesNotContain(AuthorizationGrantType.AUTHORIZATION_CODE);
	}

}
