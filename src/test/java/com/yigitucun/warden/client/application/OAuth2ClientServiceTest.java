package com.yigitucun.warden.client.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientRepository;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OAuth2ClientServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-01-15T10:00:00Z");
	private static final Instant LATER = Instant.parse("2026-01-15T12:00:00Z");
	private static final UUID REALM_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

	@Mock
	private OAuth2ClientRepository clientRepository;

	@Mock
	private PasswordEncoder passwordEncoder;

	private OAuth2ClientService clientService;

	@BeforeEach
	void setUp() {
		clientService = new OAuth2ClientService(
				clientRepository,
				passwordEncoder,
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
				new SecureRandom()
		);
	}

	@Test
	void createsConfidentialClientWithGeneratedSecretAndFastSha256HashedStorage() {
		UUID id = UUID.randomUUID();
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "web-app")).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> withId(inv.getArgument(0), id));

		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"  Web App  ",
				List.of("  CLIENT_SECRET_BASIC ", "client_secret_basic"),
				List.of("authorization_code", "refresh_token"),
				List.of("https://app.example.com/callback", "http://localhost:8080/callback"),
				List.of("https://app.example.com/logout"),
				List.of("openid", "profile", "openid"),
				true,
				false,
				OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
				OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS
		);

		OAuth2ClientWithSecret result = clientService.create(REALM_ID, "  web-app  ", settings);

		assertThat(result.rawClientSecret()).isNotBlank().hasSize(43);
		String expectedHash = Sha256SecretPasswordEncoder.encodePrefixed(result.rawClientSecret());
		assertThat(result.toString())
				.doesNotContain(result.rawClientSecret())
				.doesNotContain(expectedHash)
				.contains("[REDACTED]");

		OAuth2Client client = result.client();
		assertThat(client.id()).isEqualTo(id);
		assertThat(client.realmId()).isEqualTo(REALM_ID);
		assertThat(client.clientId()).isEqualTo("web-app");
		assertThat(client.clientName()).isEqualTo("Web App");
		assertThat(client.clientSecretHash()).isEqualTo(expectedHash).startsWith("{sha256}");
		assertThat(client.authenticationMethods()).containsExactly("client_secret_basic");
		assertThat(client.grantTypes()).containsExactly("authorization_code", "refresh_token");
		assertThat(client.redirectUris()).containsExactly("https://app.example.com/callback", "http://localhost:8080/callback");
		assertThat(client.postLogoutRedirectUris()).containsExactly("https://app.example.com/logout");
		assertThat(client.scopes()).containsExactly("openid", "profile");
		assertThat(client.requirePkce()).isTrue();
		assertThat(client.requireConsent()).isFalse();
		assertThat(client.enabled()).isTrue();
		assertThat(client.isPublic()).isFalse();
		assertThat(client.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(client.updatedAt()).isEqualTo(FIXED_NOW);
		assertThat(client.toString()).doesNotContain(expectedHash).contains("[REDACTED]");

		verify(passwordEncoder, never()).encode(any());
	}

	@Test
	void usesPasswordEncoderForCallerProvidedExplicitClientSecret() {
		UUID id = UUID.randomUUID();
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "imported-app")).thenReturn(false);
		when(passwordEncoder.encode("my-custom-secret")).thenReturn("{argon2}$argon2id$hashed-custom");
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> withId(inv.getArgument(0), id));

		OAuth2ClientWithSecret result = clientService.createWithSecret(
				REALM_ID, "imported-app", confidentialSettings(), "my-custom-secret");

		assertThat(result.rawClientSecret()).isEqualTo("my-custom-secret");
		assertThat(result.client().clientSecretHash()).isEqualTo("{argon2}$argon2id$hashed-custom");
		verify(passwordEncoder).encode("my-custom-secret");
	}

	@Test
	void createsPublicClientWithoutSecretAndWithPkceRequired() {
		UUID id = UUID.randomUUID();
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "spa-app")).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> withId(inv.getArgument(0), id));

		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"SPA App",
				List.of("none"),
				List.of("authorization_code"),
				List.of("http://127.0.0.1:3000/callback", "http://[::1]:3000/callback"),
				List.of(),
				List.of("openid"),
				true,
				true,
				900,
				3600
		);

		OAuth2ClientWithSecret result = clientService.create(REALM_ID, "spa-app", settings);

		assertThat(result.rawClientSecret()).isNull();
		assertThat(result.client().clientSecretHash()).isNull();
		assertThat(result.client().isPublic()).isTrue();
		assertThat(result.client().requirePkce()).isTrue();
		verify(passwordEncoder, never()).encode(any());
	}

	@Test
	void createsClientCredentialsClientWithoutRedirectUris() {
		UUID id = UUID.randomUUID();
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "service-worker")).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> withId(inv.getArgument(0), id));

		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Service Worker",
				List.of("client_secret_post"),
				List.of("client_credentials"),
				List.of(),
				List.of(),
				List.of("api:read"),
				false,
				false,
				600,
				3600
		);

		OAuth2ClientWithSecret result = clientService.create(REALM_ID, "service-worker", settings);

		assertThat(result.rawClientSecret()).isNotBlank();
		assertThat(result.client().redirectUris()).isEmpty();
		assertThat(result.client().grantTypes()).containsExactly("client_credentials");
	}

	@Test
	void rejectsPublicClientWithoutPkce() {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Insecure SPA",
				List.of("none"),
				List.of("authorization_code"),
				List.of("https://spa.example.com/callback"),
				List.of(),
				List.of("openid"),
				false,
				false,
				900,
				3600
		);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "insecure-spa", settings))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("PKCE");
		verify(clientRepository, never()).save(any());
	}

	@Test
	void rejectsPublicClientWithClientCredentialsGrant() {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Invalid Public Client",
				List.of("none"),
				List.of("client_credentials"),
				List.of(),
				List.of(),
				List.of(),
				true,
				false,
				900,
				3600
		);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "invalid-public", settings))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("client_credentials");
		verify(clientRepository, never()).save(any());
	}

	@Test
	void rejectsMixedPublicAndConfidentialAuthenticationMethods() {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Mixed Client",
				List.of("none", "client_secret_basic"),
				List.of("authorization_code"),
				List.of("https://app.example.com/cb"),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				3600
		);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "mixed-client", settings))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("none");
		verify(clientRepository, never()).save(any());
	}

	@Test
	void allowsAuthorizationCodeClientWithoutRedirectUrisForQuickCreate() {
		UUID id = UUID.randomUUID();
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "draft-app")).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> withId(inv.getArgument(0), id));

		OAuth2ClientSettings settings = OAuth2ClientSettings.presetFor(
				"Draft App", com.yigitucun.warden.client.domain.OAuth2ApplicationType.REGULAR_WEB, true);

		OAuth2ClientWithSecret created = clientService.create(REALM_ID, "draft-app", settings);
		assertThat(created.client().redirectUris()).isEmpty();
		assertThat(created.client().grantTypes()).containsExactly("authorization_code", "refresh_token");
		assertThat(created.client().requirePkce()).isTrue();
		assertThat(created.rawClientSecret()).isNotBlank();
	}

	@Test
	void validatesAndNormalizesApplicationIdsOnCreateAndUpdate() {
		UUID id = UUID.randomUUID();
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "mobile-app")).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> inv.getArgument(0));

		String fpLower = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
		String fpUpper = fpLower.toUpperCase(java.util.Locale.ROOT);
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Mobile App",
				List.of("none"),
				List.of("authorization_code", "refresh_token"),
				List.of("com.acme.app://callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				900,
				3600,
				com.yigitucun.warden.client.domain.OAuth2ApplicationType.NATIVE,
				true,
				null,
				List.of(),
				null,
				null,
				null,
				null,
				null,
				"  AB12CD34EF  ",
				"  com.acme.ios-app  ",
				"  com.acme.android_app  ",
				fpLower + "\n" + fpUpper
		);

		OAuth2Client created = clientService.create(REALM_ID, "mobile-app", settings).client();
		assertThat(created.iosTeamId()).isEqualTo("AB12CD34EF");
		assertThat(created.iosBundleId()).isEqualTo("com.acme.ios-app");
		assertThat(created.androidPackageName()).isEqualTo("com.acme.android_app");
		assertThat(created.androidSha256Fingerprints()).isEqualTo(fpUpper);

		OAuth2ClientSettings badTeam = new OAuth2ClientSettings(
				"Mobile App",
				List.of("none"),
				List.of("authorization_code"),
				List.of("com.acme.app://callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				900,
				3600,
				com.yigitucun.warden.client.domain.OAuth2ApplicationType.NATIVE,
				true,
				null,
				List.of(),
				null,
				null,
				null,
				null,
				null,
				"invalid",
				null,
				null,
				null
		);
		assertThatThrownBy(() -> clientService.create(REALM_ID, "bad-mobile", badTeam))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("iOS Team ID");
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = {
			"   ",
			"/relative/callback",
			"http://example.com/callback",
			"https://app.example.com/callback#fragment",
			"https://*.example.com/callback",
			"https://app.example.com/*",
			"https://user:pass@app.example.com/callback",
			"javascript:alert(1)",
			"data:text/html,hello",
			"ftp://example.com/callback",
			"https:///no-host",
			"not a valid uri"
	})
	void rejectsInvalidRedirectUris(String invalidUri) {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Web App",
				List.of("client_secret_basic"),
				List.of("authorization_code"),
				java.util.Arrays.asList(invalidUri),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				3600
		);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "web-app", settings))
				.isInstanceOf(IllegalArgumentException.class);
		verify(clientRepository, never()).save(any());
	}

	@Test
	void rejectsInvalidPostLogoutRedirectUri() {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Web App",
				List.of("client_secret_basic"),
				List.of("authorization_code"),
				List.of("https://app.example.com/callback"),
				List.of("http://example.com/logout"),
				List.of("openid"),
				true,
				false,
				900,
				3600
		);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "web-app", settings))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("Post-logout redirect URI");
		verify(clientRepository, never()).save(any());
	}

	@ParameterizedTest
	@ValueSource(strings = { "-client", "client-", ".client", "client.", "client app", "client/app" })
	void rejectsInvalidClientIds(String invalidClientId) {
		assertThatThrownBy(() -> clientService.create(REALM_ID, invalidClientId, confidentialSettings()))
				.isInstanceOf(IllegalArgumentException.class);
		verify(clientRepository, never()).save(any());
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { "   " })
	void autoGenerates32CharBase62ClientIdWhenBlankOrNull(String blankClientId) {
		when(clientRepository.existsByRealmIdAndClientId(eq(REALM_ID), anyString())).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> inv.getArgument(0));

		OAuth2ClientWithSecret created = clientService.create(REALM_ID, blankClientId, confidentialSettings());

		assertThat(created.client().clientId())
				.hasSize(OAuth2ClientService.GENERATED_CLIENT_ID_LENGTH)
				.matches("^[0-9A-Za-z]{32}$");
	}

	@Test
	void autoGeneratesDistinctClientIdsForIdenticalClientNames() {
		when(clientRepository.existsByRealmIdAndClientId(eq(REALM_ID), anyString())).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> inv.getArgument(0));

		OAuth2ClientWithSecret first = clientService.create(REALM_ID, "", confidentialSettings());
		OAuth2ClientWithSecret second = clientService.create(REALM_ID, "   ", confidentialSettings());

		assertThat(first.client().clientName()).isEqualTo(second.client().clientName());
		assertThat(first.client().clientId())
				.matches("^[0-9A-Za-z]{32}$")
				.isNotEqualTo(second.client().clientId());
	}

	@Test
	void retriesAutoGeneratedClientIdOnCollision() {
		when(clientRepository.existsByRealmIdAndClientId(eq(REALM_ID), anyString()))
				.thenReturn(true, false, false);
		when(clientRepository.save(any(OAuth2Client.class)))
				.thenThrow(new DuplicateKeyException("race collision"))
				.thenAnswer(inv -> inv.getArgument(0));

		OAuth2ClientWithSecret created = clientService.create(REALM_ID, null, confidentialSettings());

		assertThat(created.client().clientId()).matches("^[0-9A-Za-z]{32}$");
		verify(clientRepository, times(3)).existsByRealmIdAndClientId(eq(REALM_ID), anyString());
		verify(clientRepository, times(2)).save(any(OAuth2Client.class));
	}

	@Test
	void throwsWhenAutoGeneratedClientIdCollisionsExhausted() {
		when(clientRepository.existsByRealmIdAndClientId(eq(REALM_ID), anyString())).thenReturn(true);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "", confidentialSettings()))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to generate a unique client ID");
		verify(clientRepository, never()).save(any());
	}

	@Test
	void rejectsDuplicateClientIdInSameRealm() {
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "web-app")).thenReturn(true);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "web-app", confidentialSettings()))
				.isInstanceOf(OAuth2ClientAlreadyExistsException.class);
		verify(clientRepository, never()).save(any());
	}

	@Test
	void mapsDuplicateKeyExceptionOnCreateToAlreadyExists() {
		when(clientRepository.existsByRealmIdAndClientId(REALM_ID, "web-app")).thenReturn(false);
		when(clientRepository.save(any(OAuth2Client.class))).thenThrow(new DuplicateKeyException("duplicate"));

		assertThatThrownBy(() -> clientService.create(REALM_ID, "web-app", confidentialSettings()))
				.isInstanceOf(OAuth2ClientAlreadyExistsException.class);
	}

	@Test
	void updatesConfidentialClientPreservingSecretHashAndMetadata() {
		OAuth2ClientService laterService = new OAuth2ClientService(
				clientRepository,
				passwordEncoder,
				Clock.fixed(LATER, ZoneOffset.UTC),
				new SecureRandom()
		);
		UUID id = UUID.randomUUID();
		OAuth2Client existing = new OAuth2Client(
				id, REALM_ID, "web-app", "$argon2id$existing", "Old Name",
				List.of("client_secret_basic"), List.of("authorization_code"),
				List.of("https://old.example.com/cb"), List.of(), List.of("openid"),
				true, false, 900, 3600, true, FIXED_NOW, FIXED_NOW
		);
		when(clientRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> inv.getArgument(0));

		OAuth2ClientSettings updatedSettings = new OAuth2ClientSettings(
				"New Name",
				List.of("client_secret_basic", "client_secret_post"),
				List.of("authorization_code", "refresh_token"),
				List.of("https://new.example.com/cb"),
				List.of("https://new.example.com/logout"),
				List.of("openid", "email"),
				true,
				true,
				1800,
				7200
		);

		OAuth2Client updated = laterService.update(REALM_ID, id, updatedSettings);

		assertThat(updated.id()).isEqualTo(id);
		assertThat(updated.clientId()).isEqualTo("web-app");
		assertThat(updated.clientName()).isEqualTo("New Name");
		assertThat(updated.clientSecretHash()).isEqualTo("$argon2id$existing");
		assertThat(updated.authenticationMethods()).containsExactly("client_secret_basic", "client_secret_post");
		assertThat(updated.requireConsent()).isTrue();
		assertThat(updated.accessTokenTtlSeconds()).isEqualTo(1800);
		assertThat(updated.refreshTokenTtlSeconds()).isEqualTo(7200);
		assertThat(updated.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(updated.updatedAt()).isEqualTo(LATER);
	}

	@Test
	void rejectsSwitchingPublicClientToConfidentialOnUpdate() {
		UUID id = UUID.randomUUID();
		OAuth2Client publicClient = new OAuth2Client(
				id, REALM_ID, "spa-app", null, "SPA",
				List.of("none"), List.of("authorization_code"),
				List.of("https://spa.example.com/cb"), List.of(), List.of("openid"),
				true, false, 900, 3600, true, FIXED_NOW, FIXED_NOW
		);
		when(clientRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(publicClient));

		assertThatThrownBy(() -> clientService.update(REALM_ID, id, confidentialSettings()))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("public client");
		verify(clientRepository, never()).save(any());
	}

	@Test
	void rotatesSecretForConfidentialClientAndRejectsPublicClient() {
		OAuth2ClientService laterService = new OAuth2ClientService(
				clientRepository,
				passwordEncoder,
				Clock.fixed(LATER, ZoneOffset.UTC),
				new SecureRandom()
		);
		UUID confidentialId = UUID.randomUUID();
		OAuth2Client confidential = new OAuth2Client(
				confidentialId, REALM_ID, "web-app", "$argon2id$old", "Web App",
				List.of("client_secret_basic"), List.of("authorization_code"),
				List.of("https://app.example.com/cb"), List.of(), List.of("openid"),
				true, false, 900, 3600, true, FIXED_NOW, FIXED_NOW
		);
		when(clientRepository.findByRealmIdAndId(REALM_ID, confidentialId)).thenReturn(Optional.of(confidential));
		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> inv.getArgument(0));

		OAuth2ClientWithSecret rotated = laterService.rotateSecret(REALM_ID, confidentialId);

		assertThat(rotated.rawClientSecret()).isNotBlank().hasSize(43);
		assertThat(rotated.client().clientSecretHash())
				.isEqualTo(Sha256SecretPasswordEncoder.encodePrefixed(rotated.rawClientSecret()))
				.startsWith("{sha256}");
		assertThat(rotated.client().updatedAt()).isEqualTo(LATER);
		verify(passwordEncoder, never()).encode(any());

		UUID publicId = UUID.randomUUID();
		OAuth2Client publicClient = new OAuth2Client(
				publicId, REALM_ID, "spa-app", null, "SPA",
				List.of("none"), List.of("authorization_code"),
				List.of("https://spa.example.com/cb"), List.of(), List.of("openid"),
				true, false, 900, 3600, true, FIXED_NOW, FIXED_NOW
		);
		when(clientRepository.findByRealmIdAndId(REALM_ID, publicId)).thenReturn(Optional.of(publicClient));

		assertThatThrownBy(() -> laterService.rotateSecret(REALM_ID, publicId))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("public client");
	}

	@Test
	void verifiesSecretUsingPasswordEncoder() {
		UUID id = UUID.randomUUID();
		OAuth2Client client = new OAuth2Client(
				id, REALM_ID, "web-app", "$argon2id$hash", "Web App",
				List.of("client_secret_basic"), List.of("client_credentials"),
				List.of(), List.of(), List.of(), false, false, 900, 3600, true, FIXED_NOW, FIXED_NOW
		);
		when(clientRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(client));
		when(passwordEncoder.matches("correct-secret", "$argon2id$hash")).thenReturn(true);
		when(passwordEncoder.matches("wrong-secret", "$argon2id$hash")).thenReturn(false);

		assertThat(clientService.verifySecret(REALM_ID, id, "correct-secret")).isTrue();
		assertThat(clientService.verifySecret(REALM_ID, id, "wrong-secret")).isFalse();
		assertThat(clientService.verifySecret(REALM_ID, null, "correct-secret")).isFalse();
		assertThat(clientService.verifySecret(REALM_ID, id, null)).isFalse();
		assertThat(clientService.verifySecret(REALM_ID, id, "")).isFalse();
	}

	@Test
	void togglesEnabledDeletesAndHandlesMissingClient() {
		OAuth2ClientService laterService = new OAuth2ClientService(
				clientRepository,
				passwordEncoder,
				Clock.fixed(LATER, ZoneOffset.UTC),
				new SecureRandom()
		);
		UUID id = UUID.randomUUID();
		OAuth2Client existing = new OAuth2Client(
				id, REALM_ID, "web-app", "$argon2id$hash", "Web App",
				List.of("client_secret_basic"), List.of("client_credentials"),
				List.of(), List.of(), List.of(), false, false, 900, 3600, true, FIXED_NOW, FIXED_NOW
		);
		when(clientRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));

		assertThat(laterService.setEnabled(REALM_ID, id, true)).isSameAs(existing);
		verify(clientRepository, never()).save(any());

		when(clientRepository.save(any(OAuth2Client.class))).thenAnswer(inv -> inv.getArgument(0));
		OAuth2Client disabled = laterService.setEnabled(REALM_ID, id, false);
		assertThat(disabled.enabled()).isFalse();
		assertThat(disabled.updatedAt()).isEqualTo(LATER);

		laterService.delete(REALM_ID, id);
		verify(clientRepository).deleteByRealmIdAndId(REALM_ID, id);

		UUID missingId = UUID.randomUUID();
		when(clientRepository.findByRealmIdAndId(REALM_ID, missingId)).thenReturn(Optional.empty());
		assertThatThrownBy(() -> laterService.getById(REALM_ID, missingId))
				.isInstanceOf(OAuth2ClientNotFoundException.class);
	}

	@Test
	void rejectsNonPositiveTtlsAndInvalidScopes() {
		OAuth2ClientSettings zeroAccessTtl = new OAuth2ClientSettings(
				"Web App", List.of("client_secret_basic"), List.of("client_credentials"),
				List.of(), List.of(), List.of(), false, false, 0, 3600
		);
		OAuth2ClientSettings negativeRefreshTtl = new OAuth2ClientSettings(
				"Web App", List.of("client_secret_basic"), List.of("client_credentials"),
				List.of(), List.of(), List.of(), false, false, 900, -1
		);
		OAuth2ClientSettings invalidScope = new OAuth2ClientSettings(
				"Web App", List.of("client_secret_basic"), List.of("client_credentials"),
				List.of(), List.of(), List.of("bad scope"), false, false, 900, 3600
		);

		assertThatThrownBy(() -> clientService.create(REALM_ID, "app1", zeroAccessTtl))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> clientService.create(REALM_ID, "app2", negativeRefreshTtl))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> clientService.create(REALM_ID, "app3", invalidScope))
				.isInstanceOf(IllegalArgumentException.class);
	}

	private static OAuth2ClientSettings confidentialSettings() {
		return new OAuth2ClientSettings(
				"Web App",
				List.of("client_secret_basic"),
				List.of("authorization_code"),
				List.of("https://app.example.com/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
				OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS
		);
	}

	private static OAuth2Client withId(OAuth2Client client, UUID id) {
		return new OAuth2Client(
				id,
				client.realmId(),
				client.clientId(),
				client.clientSecretHash(),
				client.clientName(),
				client.authenticationMethods(),
				client.grantTypes(),
				client.redirectUris(),
				client.postLogoutRedirectUris(),
				client.scopes(),
				client.requirePkce(),
				client.requireConsent(),
				client.includeGroupsClaim(),
				client.accessTokenTtlSeconds(),
				client.refreshTokenTtlSeconds(),
				client.enabled(),
				client.applicationType(),
				client.firstParty(),
				client.description(),
				client.allowedWebOrigins(),
				client.applicationLoginUri(),
				client.nonVerifiableCallbackOverride(),
				client.jwkSetUrl(),
				client.tokenEndpointAuthSigningAlg(),
				client.x509CertificateSubjectDn(),
				client.iosTeamId(),
				client.iosBundleId(),
				client.androidPackageName(),
				client.androidSha256Fingerprints(),
				client.createdAt(),
				client.updatedAt()
		);
	}

}
