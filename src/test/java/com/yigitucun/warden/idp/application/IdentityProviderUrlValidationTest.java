package com.yigitucun.warden.idp.application;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Clock;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.idp.infrastructure.IdentityProviderRepository;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.realm.application.RealmService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class IdentityProviderUrlValidationTest {

	private final IdentityProviderService service = new IdentityProviderService(
			mock(IdentityProviderRepository.class),
			mock(RealmService.class),
			mock(KeyEncryptionService.class)
	);

	@ParameterizedTest
	@ValueSource(strings = {
			"http://idp.example.com/oauth2/token",
			"https://127.0.0.1/oauth2/token",
			"https://localhost/oauth2/token",
			"https://[::1]/oauth2/token",
			"https://10.0.0.5/oauth2/token",
			"https://192.168.1.1/oauth2/token",
			"https://172.16.0.1/oauth2/token",
			"https://169.254.169.254/latest/meta-data",
			"https://[2002:a9fe:a9fe::1]/oauth2/token",
			"https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/oauth2/token",
			"https://metadata.internal/oauth2/token",
			"https://service.local/oauth2/token",
			"https://user:pass@idp.example.com/oauth2/token"
	})
	void rejectsHttpPrivateLoopbackMetadataAndIpv6TransitionUrlsByDefault(String badUri) {
		assertThatThrownBy(() -> this.service.create(
				UUID.randomUUID(),
				IdentityProviderPreset.OIDC,
				"corp-oidc",
				"Corp OIDC",
				true,
				"client-id",
				"client-secret",
				"https://idp.example.com",
				"https://idp.example.com/authorize",
				badUri,
				"https://idp.example.com/userinfo",
				"https://idp.example.com/jwks",
				"openid email profile",
				"sub",
				"email",
				"name",
				true
		)).isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@ValueSource(strings = { "10.0.0.1", "100.64.0.1", "169.254.169.254", "172.16.0.5", "192.168.1.10" })
	void rejectsHostnamesResolvingToDisallowedPrivateOrCgnatIps(String resolvedIp) {
		OutboundUrlValidator validator = new OutboundUrlValidator(
				false,
				host -> new InetAddress[] { InetAddress.getByName(resolvedIp) }
		);
		IdentityProviderService dnsCheckedService = new IdentityProviderService(
				mock(IdentityProviderRepository.class),
				mock(RealmService.class),
				mock(KeyEncryptionService.class),
				validator,
				Clock.systemUTC(),
				CacheInvalidationService.noop(),
				null
		);

		assertThatThrownBy(() -> dnsCheckedService.create(
				UUID.randomUUID(),
				IdentityProviderType.GITHUB,
				"GitHub",
				true,
				"gh-client",
				"gh-secret",
				"",
				true
		))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("resolves to a disallowed IP address");
	}

	@Test
	void acceptsBuiltInGithubPresetWhenDnsLookupIsDisabledOffline() {
		IdentityProviderRepository repository = mock(IdentityProviderRepository.class);
		RealmService realmService = mock(RealmService.class);
		KeyEncryptionService keyEncryptionService = mock(KeyEncryptionService.class);
		when(repository.findAllByRealmId(any())).thenReturn(java.util.List.of());
		when(repository.findByRealmIdAndAlias(any(), any())).thenReturn(Optional.empty());
		when(keyEncryptionService.encrypt(eq("gh-secret"), any(EncryptionContext.class))).thenReturn("v2:k1:encrypted");
		when(repository.insert(any(IdentityProvider.class))).thenAnswer(inv -> inv.getArgument(0));

		OutboundUrlValidator offlineValidator = new OutboundUrlValidator(
				false,
				host -> {
					throw new UnknownHostException("offline test resolver: " + host);
				}
		);
		IdentityProviderService offlineService = new IdentityProviderService(
				repository,
				realmService,
				keyEncryptionService,
				offlineValidator,
				Clock.systemUTC(),
				CacheInvalidationService.noop(),
				null
		);

		IdentityProvider created = offlineService.create(
				UUID.randomUUID(),
				IdentityProviderType.GITHUB,
				"GitHub",
				true,
				"gh-client",
				"gh-secret",
				"",
				true
		);

		assertThat(created.alias()).isEqualTo("github");
		assertThat(created.authorizationUri()).isEqualTo(IdentityProviderPreset.GITHUB.authorizationUri());
	}

}
