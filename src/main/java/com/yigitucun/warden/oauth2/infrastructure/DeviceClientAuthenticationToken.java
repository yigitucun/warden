package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Map;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Transient;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

@Transient
public final class DeviceClientAuthenticationToken extends OAuth2ClientAuthenticationToken {

	public DeviceClientAuthenticationToken(
			String clientId,
			ClientAuthenticationMethod clientAuthenticationMethod,
			@Nullable Object credentials,
			@Nullable Map<String, Object> additionalParameters
	) {
		super(clientId, clientAuthenticationMethod, credentials, additionalParameters);
	}

	public DeviceClientAuthenticationToken(
			RegisteredClient registeredClient,
			ClientAuthenticationMethod clientAuthenticationMethod,
			@Nullable Object credentials
	) {
		super(registeredClient, clientAuthenticationMethod, credentials);
	}

}
