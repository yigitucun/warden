package com.yigitucun.warden.client.application;

import com.yigitucun.warden.client.domain.OAuth2Client;

public record OAuth2ClientWithSecret(
		OAuth2Client client,
		String rawClientSecret
) {

	@Override
	public String toString() {
		return "OAuth2ClientWithSecret[client=" + client
				+ ", rawClientSecret=" + (rawClientSecret != null ? "[REDACTED]" : "null")
				+ "]";
	}

}
