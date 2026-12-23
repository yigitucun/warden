package com.yigitucun.warden.passkey.application;

import com.yigitucun.warden.web.WardenPublicUrl;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PasskeySettingsTest {

	@Test
	void derivesRpIdAndOriginFromWardenPublicUrlStrippingPathAndDefaultPort() {
		WardenPublicUrl publicUrl = new WardenPublicUrl("https://auth.example.com:443/warden/");
		PasskeySettings settings = new PasskeySettings(publicUrl);

		assertThat(settings.rpId()).isEqualTo("auth.example.com");
		assertThat(settings.allowedOriginStrings()).containsExactly("https://auth.example.com");
		assertThat(settings.isAllowedOrigin("https://auth.example.com")).isTrue();
		assertThat(settings.isAllowedOrigin("https://auth.example.com:8443")).isFalse();
		assertThat(settings.isAllowedOrigin("http://auth.example.com")).isFalse();
	}

	@Test
	void preservesNonDefaultPortInDerivedOrigin() {
		WardenPublicUrl publicUrl = new WardenPublicUrl("http://localhost:8080");
		PasskeySettings settings = new PasskeySettings(publicUrl);

		assertThat(settings.rpId()).isEqualTo("localhost");
		assertThat(settings.allowedOriginStrings()).containsExactly("http://localhost:8080");
		assertThat(settings.isAllowedOrigin("http://localhost:8080")).isTrue();
		assertThat(settings.isAllowedOrigin("http://localhost:9090")).isFalse();
	}

	@Test
	void allowsRegistrableDomainSuffixRpIdAcrossMultipleAllowedOrigins() {
		WardenPublicUrl publicUrl = new WardenPublicUrl("https://auth.example.com");
		PasskeySettings settings = new PasskeySettings(
				publicUrl,
				"example.com",
				"https://auth.example.com, https://login.example.com:8443"
		);

		assertThat(settings.rpId()).isEqualTo("example.com");
		assertThat(settings.allowedOriginStrings())
				.containsExactly("https://auth.example.com", "https://login.example.com:8443");
	}

	@Test
	void rejectsSingleLabelTldSuffixAsRpId() {
		WardenPublicUrl publicUrl = new WardenPublicUrl("https://auth.example.com");

		assertThatThrownBy(() -> new PasskeySettings(publicUrl, "com", ""))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("not valid for allowed origin");
	}

	@Test
	void rejectsMismatchedRpIdAgainstAllowedOrigins() {
		WardenPublicUrl publicUrl = new WardenPublicUrl("https://auth.example.com");

		assertThatThrownBy(() -> new PasskeySettings(
				publicUrl,
				"example.com",
				"https://auth.example.com,https://evil.other.com"
		))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("evil.other.com");
	}

	@Test
	void rejectsAllowedOriginWithPathOrQuery() {
		WardenPublicUrl publicUrl = new WardenPublicUrl("https://auth.example.com");

		assertThatThrownBy(() -> new PasskeySettings(publicUrl, "", "https://auth.example.com/path"))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("must not contain a path");

		assertThatThrownBy(() -> new PasskeySettings(publicUrl, "", "https://auth.example.com?foo=bar"))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("query or fragment");
	}

}
