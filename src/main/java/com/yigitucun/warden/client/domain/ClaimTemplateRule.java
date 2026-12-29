package com.yigitucun.warden.client.domain;

import java.util.Locale;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ClaimTemplateRule(
		String claimName,
		ClaimTemplateSource source,
		String path,
		Object staticValue,
		ClaimTemplateTarget target
) {

	public static final Set<String> RESERVED_CLAIMS = Set.of(
			"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "azp",
			"nonce", "auth_time", "at_hash", "c_hash", "sid", "scope",
			"scp", "client_id", "events", "typ", "acr", "amr"
	);

	public static boolean isReservedClaim(String claimName) {
		if (claimName == null || claimName.isBlank()) {
			return false;
		}
		return RESERVED_CLAIMS.contains(claimName.trim().toLowerCase(Locale.ROOT));
	}

}
