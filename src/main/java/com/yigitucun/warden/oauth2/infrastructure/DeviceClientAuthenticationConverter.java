package com.yigitucun.warden.oauth2.infrastructure;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.StringUtils;

public final class DeviceClientAuthenticationConverter implements AuthenticationConverter {

	private final RequestMatcher deviceAuthorizationRequestMatcher;
	private final RequestMatcher deviceAccessTokenRequestMatcher;

	public DeviceClientAuthenticationConverter() {
		PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
		this.deviceAuthorizationRequestMatcher = new AndRequestMatcher(
				paths.matcher(HttpMethod.POST, "/realms/{realm}/oauth2/device_authorization"),
				request -> request.getParameter(OAuth2ParameterNames.CLIENT_ID) != null
		);
		this.deviceAccessTokenRequestMatcher = new AndRequestMatcher(
				paths.matcher(HttpMethod.POST, "/realms/{realm}/oauth2/token"),
				request -> AuthorizationGrantType.DEVICE_CODE.getValue()
						.equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE)),
				request -> request.getParameter(OAuth2ParameterNames.DEVICE_CODE) != null,
				request -> request.getParameter(OAuth2ParameterNames.CLIENT_ID) != null
		);
	}

	@Override
	public @Nullable Authentication convert(HttpServletRequest request) {
		if (!this.deviceAuthorizationRequestMatcher.matches(request)
				&& !this.deviceAccessTokenRequestMatcher.matches(request)) {
			return null;
		}

		// Defer to confidential client authentication converters when credentials are supplied
		if (StringUtils.hasText(request.getHeader(HttpHeaders.AUTHORIZATION))
				|| request.getParameter(OAuth2ParameterNames.CLIENT_SECRET) != null) {
			return null;
		}

		String[] clientIds = request.getParameterValues(OAuth2ParameterNames.CLIENT_ID);
		if (clientIds == null || clientIds.length != 1 || !StringUtils.hasText(clientIds[0])) {
			throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
		}

		return new DeviceClientAuthenticationToken(
				clientIds[0].trim(),
				ClientAuthenticationMethod.NONE,
				null,
				null
		);
	}

}
