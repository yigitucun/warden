package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

public final class WardenAuthorizationCodeRequestOrganizationValidatorTestHelper {

	private WardenAuthorizationCodeRequestOrganizationValidatorTestHelper() {
	}

	public static void assertCrossRealmDeniedWithoutOrgParam(
			OAuth2ClientService clientService,
			Realm targetRealm,
			OAuth2Client targetClient,
			UUID otherRealmId,
			UUID otherUserId
	) {
		WardenAuthorizationCodeRequestOrganizationValidator validator =
				new WardenAuthorizationCodeRequestOrganizationValidator(clientService, mock(OrganizationLookup.class));

		WardenUserDetails crossRealmPrincipal = new WardenUserDetails(
				otherRealmId, otherUserId, "alice", null, true, List.of());
		Authentication principalAuth = UsernamePasswordAuthenticationToken.authenticated(
				crossRealmPrincipal, null, crossRealmPrincipal.getAuthorities());

		OAuth2AuthorizationCodeRequestAuthenticationToken authRequest =
				new OAuth2AuthorizationCodeRequestAuthenticationToken(
						"http://localhost/realms/" + targetRealm.name() + "/oauth2/authorize",
						targetClient.clientId(),
						principalAuth,
						targetClient.redirectUris().getFirst(),
						"st-1",
						Set.of("openid"),
						Map.of()
				);
		RegisteredClient registeredClient = RegisteredClient.withId(targetClient.id().toString())
				.clientId(targetClient.clientId())
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri(targetClient.redirectUris().getFirst())
				.scope("openid")
				.build();
		OAuth2AuthorizationCodeRequestAuthenticationContext context =
				OAuth2AuthorizationCodeRequestAuthenticationContext.with(authRequest)
						.registeredClient(registeredClient)
						.build();

		RealmContext.callWith(targetRealm, () -> {
			assertThatThrownBy(() -> validator.accept(context))
					.isInstanceOf(OAuth2AuthorizationCodeRequestAuthenticationException.class)
					.satisfies(ex -> {
						var oauthEx = (OAuth2AuthorizationCodeRequestAuthenticationException) ex;
						assertThat(oauthEx.getError().getErrorCode()).isEqualTo("access_denied");
					});
			return null;
		});
	}

}
