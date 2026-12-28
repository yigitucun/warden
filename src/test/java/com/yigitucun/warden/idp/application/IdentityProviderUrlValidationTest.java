package com.yigitucun.warden.idp.application;

import java.util.UUID;

import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.idp.infrastructure.IdentityProviderRepository;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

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

}
