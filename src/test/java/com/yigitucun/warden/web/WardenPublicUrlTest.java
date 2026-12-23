package com.yigitucun.warden.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WardenPublicUrlTest {

	@Test
	void normalizesTrailingSlashesCaseAndDefaultPorts() {
		assertThat(new WardenPublicUrl("https://Auth.Example.com/").baseUrl())
				.isEqualTo("https://auth.example.com");
		assertThat(new WardenPublicUrl("https://auth.example.com:443///").baseUrl())
				.isEqualTo("https://auth.example.com");
		assertThat(new WardenPublicUrl("http://localhost:80/").baseUrl())
				.isEqualTo("http://localhost");
		assertThat(new WardenPublicUrl("http://localhost:8080/").baseUrl())
				.isEqualTo("http://localhost:8080");
		assertThat(new WardenPublicUrl("https://auth.example.com:8443/warden/").baseUrl())
				.isEqualTo("https://auth.example.com:8443/warden");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"",
			"   ",
			"auth.example.com",
			"ftp://auth.example.com",
			"javascript:alert(1)",
			"https://",
			"https://user:pass@auth.example.com",
			"https://auth.example.com?foo=bar",
			"https://auth.example.com#section",
			"not a valid url"
	})
	void rejectsInvalidPublicUrls(String invalidUrl) {
		assertThatThrownBy(() -> new WardenPublicUrl(invalidUrl))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("warden.public-url");
	}

}
