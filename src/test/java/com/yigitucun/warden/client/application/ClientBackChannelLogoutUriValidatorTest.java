package com.yigitucun.warden.client.application;

import java.net.InetAddress;
import java.net.UnknownHostException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientBackChannelLogoutUriValidatorTest {

	@Test
	void acceptsValidPublicHttpsUriWithNonResolvingDnsAtSaveTime() {
		ClientBackChannelLogoutUriValidator validator = new ClientBackChannelLogoutUriValidator(
				false,
				host -> {
					throw new UnknownHostException("offline");
				}
		);
		String validated = validator.validateForSave("https://rp.example.com/oidc/backchannel-logout");
		assertThat(validated).isEqualTo("https://rp.example.com/oidc/backchannel-logout");
	}

	@Test
	void acceptsValidPublicHttpsUriResolvingToPublicIp() throws Exception {
		InetAddress publicIp = InetAddress.getByAddress("rp.example.com", new byte[] { 93, (byte) 184, (byte) 216, 34 });
		ClientBackChannelLogoutUriValidator validator = new ClientBackChannelLogoutUriValidator(
				false,
				host -> new InetAddress[] { publicIp }
		);
		assertThat(validator.validateForSave("https://rp.example.com/logout"))
				.isEqualTo("https://rp.example.com/logout");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"http://rp.example.com/logout",
			"https://localhost/logout",
			"https://sub.localhost/logout",
			"https://127.0.0.1/logout",
			"https://[::1]/logout",
			"https://10.0.0.1/logout",
			"https://172.16.0.1/logout",
			"https://192.168.1.10/logout",
			"https://169.254.169.254/latest/meta-data",
			"https://service.local/logout",
			"https://api.internal/logout",
			"https://2130706433/logout",
			"https://0x7f000001/logout",
			"https://user:pass@rp.example.com/logout",
			"https://rp.example.com/logout#frag",
			"https://*.example.com/logout"
	})
	void rejectsSsrfAndInvalidUrisByDefault(String candidate) {
		ClientBackChannelLogoutUriValidator validator = new ClientBackChannelLogoutUriValidator(
				false,
				host -> {
					throw new UnknownHostException("offline");
				}
		);
		assertThatThrownBy(() -> validator.validateForSave(candidate))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("backchannel_logout_uri");
	}

	@Test
	void rejectsHostnameResolvingToPrivateIpAtSaveAndRuntime() throws Exception {
		InetAddress privateIp = InetAddress.getByAddress("rebind.example.com", new byte[] { 10, 0, 0, 5 });
		ClientBackChannelLogoutUriValidator validator = new ClientBackChannelLogoutUriValidator(
				false,
				host -> new InetAddress[] { privateIp }
		);
		assertThatThrownBy(() -> validator.validateForSave("https://rebind.example.com/logout"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("disallowed IP");
		assertThatThrownBy(() -> validator.validateAndResolveTarget("https://rebind.example.com/logout"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("disallowed IP");
	}

	@Test
	void rejectsUriExceedingMaxLength() {
		ClientBackChannelLogoutUriValidator validator = new ClientBackChannelLogoutUriValidator(
				false,
				host -> {
					throw new UnknownHostException("offline");
				}
		);
		String tooLong = "https://rp.example.com/" + "a".repeat(1000);
		assertThatThrownBy(() -> validator.validateForSave(tooLong))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("1000");
	}

	@Test
	void allowInsecureTargetsPermitsLoopbackButStillBlocksPrivateAndMetadataIps() {
		ClientBackChannelLogoutUriValidator validator = new ClientBackChannelLogoutUriValidator(true);
		assertThat(validator.validateForSave("http://127.0.0.1:8081/logout"))
				.isEqualTo("http://127.0.0.1:8081/logout");
		assertThatThrownBy(() -> validator.validateForSave("http://10.0.0.1/logout"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> validator.validateForSave("http://169.254.169.254/latest/meta-data"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> validator.validateForSave("http://internal.internal/logout"))
				.isInstanceOf(IllegalArgumentException.class);
	}

}
