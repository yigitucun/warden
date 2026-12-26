package com.yigitucun.warden.oauth2.infrastructure;

import java.security.Principal;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.exc.InvalidTypeIdException;
import tools.jackson.databind.json.JsonMapper;

import com.yigitucun.warden.security.domain.WardenUserDetails;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WardenOAuth2AuthorizationServiceJacksonTest {

	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	@Test
	void roundTripsUnmodifiableAuthorizationAttributesWithOrgParamAndWardenUserDetails() {
		JsonMapper mapper = WardenOAuth2AuthorizationService.createJsonMapper();

		WardenUserDetails principal = new WardenUserDetails(
				UUID.randomUUID(),
				UUID.randomUUID(),
				"alice",
				null,
				true,
				List.of("USER")
		);
		UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
				principal,
				null,
				List.of(FactorGrantedAuthority.fromAuthority("FACTOR_PASSWORD"))
		);
		auth.setDetails(new WebAuthenticationDetails("127.0.0.1", "session-123"));

		OAuth2AuthorizationRequest authRequest = OAuth2AuthorizationRequest.authorizationCode()
				.authorizationUri("http://localhost:18095/realms/master/oauth2/authorize")
				.clientId("acme-portal")
				.redirectUri("http://localhost:19999/callback")
				.scopes(Set.of("openid", "profile", "email"))
				.state("qa-state-123")
				.additionalParameters(Map.of("organization", "acme"))
				.build();

		Map<String, Object> attrs = new LinkedHashMap<>();
		attrs.put(Principal.class.getName(), auth);
		attrs.put(OAuth2AuthorizationRequest.class.getName(), authRequest);
		Map<String, Object> unmodifiable = Collections.unmodifiableMap(attrs);

		String json = mapper.writeValueAsString(unmodifiable);
		assertThat(json).contains("java.util.Collections$UnmodifiableMap");
		assertThat(json).contains("\"organization\":\"acme\"");

		Map<String, Object> restored = mapper.readValue(json, MAP_TYPE);
		assertThat(restored).containsKeys(Principal.class.getName(), OAuth2AuthorizationRequest.class.getName());

		OAuth2AuthorizationRequest restoredReq =
				(OAuth2AuthorizationRequest) restored.get(OAuth2AuthorizationRequest.class.getName());
		assertThat(restoredReq.getAdditionalParameters()).containsEntry("organization", "acme");

		UsernamePasswordAuthenticationToken restoredAuth =
				(UsernamePasswordAuthenticationToken) restored.get(Principal.class.getName());
		assertThat(restoredAuth.getPrincipal()).isInstanceOf(WardenUserDetails.class);
		assertThat(((WardenUserDetails) restoredAuth.getPrincipal()).getUsername()).isEqualTo("alice");
		assertThat(restoredAuth.getDetails()).isInstanceOf(WebAuthenticationDetails.class);
	}

	@Test
	void rejectsDisallowedPolymorphicType() {
		JsonMapper mapper = WardenOAuth2AuthorizationService.createJsonMapper();
		String maliciousJson = "{\"@class\":\"java.util.Collections$UnmodifiableMap\",\"x\":{\"@class\":\"java.lang.ProcessBuilder\"}}";

		assertThatThrownBy(() -> mapper.readValue(maliciousJson, MAP_TYPE))
				.isInstanceOf(InvalidTypeIdException.class);
	}

}
