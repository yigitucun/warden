package com.yigitucun.warden.organization.infrastructure;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warden.dns")
public class WardenDnsProperties {

	public static final int DEFAULT_TIMEOUT_MS = 3_000;
	public static final int MAX_TIMEOUT_MS = 30_000;

	private List<String> nameservers = new ArrayList<>();
	private int timeoutMs = DEFAULT_TIMEOUT_MS;

	public List<String> getNameservers() {
		return this.nameservers;
	}

	public void setNameservers(List<String> nameservers) {
		this.nameservers = nameservers == null ? new ArrayList<>() : new ArrayList<>(nameservers);
	}

	public int getTimeoutMs() {
		return this.timeoutMs;
	}

	public void setTimeoutMs(int timeoutMs) {
		if (timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
			throw new IllegalArgumentException(
					"warden.dns.timeout-ms must be between 1 and " + MAX_TIMEOUT_MS);
		}
		this.timeoutMs = timeoutMs;
	}

}
