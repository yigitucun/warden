package com.yigitucun.warden;

import java.net.UnknownHostException;

import com.yigitucun.warden.outbound.OutboundUrlValidator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

/**
 * Prevents Spring Boot integration tests running under the {@code test} profile from
 * performing live OS DNS lookups during save-time SSRF validation (for example, when
 * creating built-in social presets such as GitHub or Google on CI runners whose DNS
 * maps {@code github.com}/{@code api.github.com} to internal/private addresses).
 *
 * <p>All syntactic, scheme, hostname ({@code localhost}, {@code *.local},
 * {@code *.internal}), obfuscated-IP, and literal IPv4/IPv6 SSRF checks in
 * {@link OutboundUrlValidator} remain fully active.
 */
@Configuration(proxyBeanMethods = false)
@Profile("test")
public class TestOutboundDnsConfiguration {

	@Bean
	public OutboundUrlValidator.DnsResolver testOutboundDnsResolver() {
		return host -> {
			throw new UnknownHostException("Live DNS lookup disabled in test profile: " + host);
		};
	}

}
