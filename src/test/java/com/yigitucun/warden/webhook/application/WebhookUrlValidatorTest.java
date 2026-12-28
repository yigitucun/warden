package com.yigitucun.warden.webhook.application;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WebhookUrlValidatorTest {

	@ParameterizedTest
	@ValueSource(strings = {
			"127.0.0.1",
			"::1",
			"10.0.0.1",
			"192.168.1.1",
			"172.16.0.1",
			"169.254.169.254",
			"0.0.0.0",
			"100.64.0.1",
			"224.0.0.1",
			"fc00::1",
			"fd12:3456:789a::1",
			"fe80::1",
			"2002:a9fe:a9fe::1",
			"2001:0000:4136:e378:8000:63bf:3fff:fdd2"
	})
	void blocksPrivateLoopbackLinkLocalAndMetadataAddressesByDefault(String ip) throws Exception {
		InetAddress resolved = InetAddress.getByName(ip);
		WebhookUrlValidator validator = new WebhookUrlValidator(false, host -> new InetAddress[] { resolved });

		assertThatThrownBy(() -> validator.validateAndResolve("https://hooks.example.com/events"))
				.isInstanceOf(WebhookValidationException.class)
				.hasMessageContaining("disallowed IP");
	}

	@Test
	void blocksHttpSchemeWhenInsecureTargetsDisabled() throws Exception {
		InetAddress publicIp = InetAddress.getByName("93.184.216.34");
		WebhookUrlValidator validator = new WebhookUrlValidator(false, host -> new InetAddress[] { publicIp });

		assertThatThrownBy(() -> validator.validateAndResolve("http://hooks.example.com/events"))
				.isInstanceOf(WebhookValidationException.class)
				.hasMessageContaining("https://");
	}

	@Test
	void blocksNonHttpSchemesAndUserinfo() throws Exception {
		InetAddress publicIp = InetAddress.getByName("93.184.216.34");
		WebhookUrlValidator validator = new WebhookUrlValidator(true, host -> new InetAddress[] { publicIp });

		assertThatThrownBy(() -> validator.validateAndResolve("file:///etc/passwd"))
				.isInstanceOf(WebhookValidationException.class);
		assertThatThrownBy(() -> validator.validateAndResolve("https://user:pass@hooks.example.com/events"))
				.isInstanceOf(WebhookValidationException.class)
				.hasMessageContaining("userinfo");
	}

	@Test
	void allowsHttpsPublicIpv4AndIpv6() throws Exception {
		InetAddress publicIpv4 = InetAddress.getByName("93.184.216.34");
		InetAddress publicIpv6 = InetAddress.getByName("2606:2800:220:1:248:1893:25c8:1946");
		WebhookUrlValidator validator = new WebhookUrlValidator(false, host -> new InetAddress[] { publicIpv4, publicIpv6 });

		URI uri = validator.validateAndResolve("https://hooks.example.com/warden");
		assertThat(uri.toString()).isEqualTo("https://hooks.example.com/warden");
	}

	@Test
	void blocksHostIfAnyResolvedIpIsDisallowed() throws Exception {
		InetAddress publicIp = InetAddress.getByName("93.184.216.34");
		InetAddress metadataIp = InetAddress.getByName("169.254.169.254");
		WebhookUrlValidator validator = new WebhookUrlValidator(false, host -> new InetAddress[] { publicIp, metadataIp });

		assertThatThrownBy(() -> validator.validateAndResolve("https://dual.example.com/warden"))
				.isInstanceOf(WebhookValidationException.class)
				.hasMessageContaining("disallowed IP");
	}

	@Test
	void allowsHttpAndLoopbackOnlyWhenInsecureTargetsEnabled() throws Exception {
		InetAddress loopbackV4 = InetAddress.getByName("127.0.0.1");
		WebhookUrlValidator validator = new WebhookUrlValidator(true, host -> new InetAddress[] { loopbackV4 });

		URI uri = validator.validateAndResolve("http://127.0.0.1:8080/hook");
		assertThat(uri.getHost()).isEqualTo("127.0.0.1");

		// Even with allowInsecureTargets=true, cloud metadata & RFC1918 remain blocked
		InetAddress metadataIp = InetAddress.getByName("169.254.169.254");
		WebhookUrlValidator metadataValidator = new WebhookUrlValidator(true, host -> new InetAddress[] { metadataIp });
		assertThatThrownBy(() -> metadataValidator.validateAndResolve("http://169.254.169.254/latest/meta-data"))
				.isInstanceOf(WebhookValidationException.class);
	}

	@Test
	void blocksUnresolvableHosts() {
		WebhookUrlValidator validator = new WebhookUrlValidator(false, host -> {
			throw new UnknownHostException(host);
		});

		assertThatThrownBy(() -> validator.validateAndResolve("https://nonexistent.invalid/hook"))
				.isInstanceOf(WebhookValidationException.class)
				.hasMessageContaining("could not be resolved");
	}

}
