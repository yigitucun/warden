package com.yigitucun.warden.client.application;

import java.net.InetAddress;
import java.net.UnknownHostException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientJwkSetUrlValidatorTest {

	private final ClientJwkSetUrlValidator validator = new ClientJwkSetUrlValidator(
			false,
			host -> switch (host) {
				case "keys.example.com" -> new InetAddress[] { InetAddress.getByName("93.184.216.34") };
				case "rebind.example.com" -> new InetAddress[] { InetAddress.getByName("169.254.169.254") };
				case "private.example.com" -> new InetAddress[] { InetAddress.getByName("10.0.1.5") };
				case "ipv6-ula.example.com" -> new InetAddress[] { InetAddress.getByName("fd00::1") };
				case "ipv6-mapped.example.com" -> new InetAddress[] { InetAddress.getByName("::ffff:127.0.0.1") };
				case "missing.example.com" -> throw new UnknownHostException("unknown");
				default -> new InetAddress[] { InetAddress.getByName(host) };
			}
	);

	@Test
	void acceptsValidPublicHttpsUrl() {
		assertThat(validator.validateForSave("https://keys.example.com/.well-known/jwks.json"))
				.isEqualTo("https://keys.example.com/.well-known/jwks.json");
		assertThat(validator.validateAndResolve("https://keys.example.com/.well-known/jwks.json").getHost())
				.isEqualTo("keys.example.com");
		ClientJwkSetUrlValidator.ResolvedJwkSetTarget target =
				validator.validateAndResolveTarget("https://keys.example.com/.well-known/jwks.json");
		assertThat(target.uri().getHost()).isEqualTo("keys.example.com");
		assertThat(target.addresses())
				.extracting(InetAddress::getHostAddress)
				.containsExactly("93.184.216.34");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"http://keys.example.com/jwks.json",
			"https://127.0.0.1/jwks.json",
			"https://127.0.0.2:8443/jwks.json",
			"https://localhost/jwks.json",
			"https://[::1]/jwks.json",
			"https://169.254.169.254/latest/meta-data",
			"https://10.0.0.1/jwks.json",
			"https://172.16.0.1/jwks.json",
			"https://192.168.1.1/jwks.json",
			"https://[fc00::1]/jwks.json",
			"https://[fe80::1]/jwks.json",
			"https://[2002:a9fe:a9fe::1]/jwks.json",
			"https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/jwks.json",
			"https://2130706433/jwks.json",
			"https://0x7f000001/jwks.json",
			"https://0177.0.0.1/jwks.json",
			"https://127.1/jwks.json",
			"https://0x7f.0.0.1/jwks.json",
			"https://service.local/jwks.json",
			"https://service.local./jwks.json",
			"https://localhost./jwks.json",
			"https://metadata.internal/jwks.json",
			"https://metadata.internal./jwks.json",
			"https://user:pass@keys.example.com/jwks.json",
			"https://keys.example.com/jwks.json#frag",
			"https://*.example.com/jwks.json",
			"https://rebind.example.com/jwks.json",
			"https://private.example.com/jwks.json",
			"https://ipv6-ula.example.com/jwks.json",
			"https://ipv6-mapped.example.com/jwks.json"
	})
	void rejectsSsrfAndInvalidUrls(String url) {
		assertThatThrownBy(() -> validator.validateForSave(url))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void validateAndResolveFailsClosedOnUnresolvableHost() {
		assertThatThrownBy(() -> validator.validateAndResolve("https://missing.example.com/jwks.json"))
				.isInstanceOf(IllegalArgumentException.class);
	}

}
