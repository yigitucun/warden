package com.yigitucun.warden.oauth2.infrastructure;

import java.io.IOException;
import java.net.URI;
import java.security.Principal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.ratelimit.web.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import org.jspecify.annotations.Nullable;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.StandardClaimNames;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfiguration {

	public static final String GROUPS_SCOPE = "groups";
	public static final String GROUPS_CLAIM = "groups";
	public static final String ROLES_CLAIM = "roles";

	private static final Set<String> PROFILE_CLAIMS = Set.of(
			StandardClaimNames.NAME,
			StandardClaimNames.FAMILY_NAME,
			StandardClaimNames.GIVEN_NAME,
			StandardClaimNames.MIDDLE_NAME,
			StandardClaimNames.NICKNAME,
			StandardClaimNames.PREFERRED_USERNAME,
			StandardClaimNames.PROFILE,
			StandardClaimNames.PICTURE,
			StandardClaimNames.WEBSITE,
			StandardClaimNames.GENDER,
			StandardClaimNames.BIRTHDATE,
			StandardClaimNames.ZONEINFO,
			StandardClaimNames.LOCALE,
			StandardClaimNames.UPDATED_AT
	);
	private static final Set<String> EMAIL_CLAIMS = Set.of(
			StandardClaimNames.EMAIL,
			StandardClaimNames.EMAIL_VERIFIED
	);
	private static final Set<String> ADDRESS_CLAIMS = Set.of(StandardClaimNames.ADDRESS);
	private static final Set<String> PHONE_CLAIMS = Set.of(
			StandardClaimNames.PHONE_NUMBER,
			StandardClaimNames.PHONE_NUMBER_VERIFIED
	);

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	SecurityFilterChain authorizationServerSecurityFilterChain(
			HttpSecurity http,
			RateLimitingFilter rateLimitingFilter,
			GroupService groupService,
			OAuth2ClientService clientService,
			UserService userService
	) throws Exception {
		PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
		RequestMatcher oauth2RealmEndpoints = new OrRequestMatcher(
				paths.matcher("/realms/{realm}/oauth2/**"),
				paths.matcher("/realms/{realm}/.well-known/**"),
				paths.matcher("/realms/{realm}/userinfo"),
				paths.matcher("/realms/{realm}/connect/**")
		);

		http.oauth2AuthorizationServer(authorizationServer -> {
			authorizationServer.authorizationEndpoint(authorizationEndpoint -> authorizationEndpoint
					.consentPage("/oauth2/consent")
			);
			authorizationServer.oidc(oidc -> oidc
					.providerConfigurationEndpoint(providerConfiguration -> providerConfiguration
							.providerConfigurationCustomizer(builder -> {
								builder.scopes(scopes -> {
									for (String supportedScope : List.of(
											OidcScopes.PROFILE,
											OidcScopes.EMAIL,
											GROUPS_SCOPE
									)) {
										if (!scopes.contains(supportedScope)) {
											scopes.add(supportedScope);
										}
									}
								});
								builder.claims(metadata -> {
									@SuppressWarnings("unchecked")
									List<String> claimsSupported = (List<String>) metadata.computeIfAbsent(
											"claims_supported",
											ignored -> new ArrayList<>(List.of(StandardClaimNames.SUB))
									);
									for (String supportedClaim : List.of(ROLES_CLAIM, GROUPS_CLAIM)) {
										if (!claimsSupported.contains(supportedClaim)) {
											claimsSupported.add(supportedClaim);
										}
									}
								});
							})
					)
					.userInfoEndpoint(userInfo -> userInfo
							.userInfoMapper(oidcUserInfoMapper(groupService, clientService, userService))
					)
			);
			RequestMatcher endpointsMatcher = authorizationServer.getEndpointsMatcher();
			RequestMatcher realmEndpointsMatcher = new AndRequestMatcher(oauth2RealmEndpoints, endpointsMatcher);
			http.securityMatcher(realmEndpointsMatcher);
		});

		http.addFilterBefore(rateLimitingFilter, SecurityContextHolderFilter.class);
		http.addFilterAfter(new RealmConsentRedirectFilter(), SecurityContextHolderFilter.class);
		http.authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated());
		http.oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()));
		http.exceptionHandling(exceptions -> exceptions
				.defaultAuthenticationEntryPointFor(
						(request, response, authException) -> {
							String realmName = RealmContext.currentOptional()
									.map(Realm::name)
									.orElse(Realm.MASTER_NAME);
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login");
						},
						createHtmlRequestMatcher()
				)
		);

		return http.build();
	}

	@Bean
	AuthorizationServerSettings authorizationServerSettings() {
		return AuthorizationServerSettings.builder()
				.multipleIssuersAllowed(true)
				.build();
	}

	@Bean
	OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer(GroupService groupService) {
		return context -> {
			boolean isAccessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
			boolean isIdToken = context.getTokenType() != null
					&& OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue());
			if (!isAccessToken && !isIdToken) {
				return;
			}
			if (context.getPrincipal() != null
					&& context.getPrincipal().getPrincipal() instanceof WardenUserDetails userDetails) {
				List<String> roles = groupService.findEffectiveRoleNamesByUser(
						userDetails.getRealmId(),
						userDetails.getUserId()
				);
				context.getClaims().claim(ROLES_CLAIM, new ArrayList<>(roles));

				boolean hasGroupsScope = context.getAuthorizedScopes() != null
						&& context.getAuthorizedScopes().contains(GROUPS_SCOPE);
				boolean clientIncludesGroups = context.getRegisteredClient() != null
						&& Boolean.TRUE.equals(context.getRegisteredClient().getClientSettings()
								.getSetting(WardenRegisteredClientRepository.SETTING_INCLUDE_GROUPS_CLAIM));
				if (hasGroupsScope || clientIncludesGroups) {
					List<String> groups = groupService.findGroupNamesByUser(
							userDetails.getRealmId(),
							userDetails.getUserId()
					);
					context.getClaims().claim(GROUPS_CLAIM, new ArrayList<>(groups));
				}
			}
		};
	}

	private static Function<OidcUserInfoAuthenticationContext, OidcUserInfo> oidcUserInfoMapper(
			GroupService groupService,
			OAuth2ClientService clientService,
			UserService userService
	) {
		return context -> {
			OAuth2Authorization authorization = context.getAuthorization();
			Map<String, Object> claims = new LinkedHashMap<>();

			OAuth2Authorization.Token<OAuth2AccessToken> accessToken = authorization.getAccessToken();
			if (accessToken != null && accessToken.getClaims() != null
					&& accessToken.getClaims().get(StandardClaimNames.SUB) != null) {
				claims.put(StandardClaimNames.SUB, accessToken.getClaims().get(StandardClaimNames.SUB));
			}
			claims.putIfAbsent(StandardClaimNames.SUB, authorization.getPrincipalName());

			Set<String> grantedScopes = context.getAccessToken().getScopes();
			OAuth2Authorization.Token<OidcIdToken> idToken = authorization.getToken(OidcIdToken.class);
			if (idToken != null && idToken.getClaims() != null) {
				copyStandardScopeClaims(idToken.getClaims(), grantedScopes, claims);
			}
			else if (accessToken != null && accessToken.getClaims() != null) {
				copyStandardScopeClaims(accessToken.getClaims(), grantedScopes, claims);
			}

			ResolvedUserPrincipal resolvedUser = resolveUserPrincipal(authorization, userService);
			if (resolvedUser != null) {
				List<String> roles = groupService.findEffectiveRoleNamesByUser(
						resolvedUser.realmId(),
						resolvedUser.userId()
				);
				claims.put(ROLES_CLAIM, new ArrayList<>(roles));

				boolean hasGroupsScope = grantedScopes.contains(GROUPS_SCOPE)
						|| authorization.getAuthorizedScopes().contains(GROUPS_SCOPE);
				boolean clientIncludesGroups = resolveClientIncludesGroups(
						resolvedUser.realmId(),
						authorization.getRegisteredClientId(),
						clientService
				);
				if (hasGroupsScope || clientIncludesGroups) {
					List<String> groups = groupService.findGroupNamesByUser(
							resolvedUser.realmId(),
							resolvedUser.userId()
					);
					claims.put(GROUPS_CLAIM, new ArrayList<>(groups));
				}
			}

			return new OidcUserInfo(claims);
		};
	}

	private static void copyStandardScopeClaims(
			Map<String, Object> sourceClaims,
			Set<String> grantedScopes,
			Map<String, Object> targetClaims
	) {
		if (grantedScopes.contains(OidcScopes.PROFILE)) {
			copyMatchingClaims(sourceClaims, PROFILE_CLAIMS, targetClaims);
		}
		if (grantedScopes.contains(OidcScopes.EMAIL)) {
			copyMatchingClaims(sourceClaims, EMAIL_CLAIMS, targetClaims);
		}
		if (grantedScopes.contains(OidcScopes.ADDRESS)) {
			copyMatchingClaims(sourceClaims, ADDRESS_CLAIMS, targetClaims);
		}
		if (grantedScopes.contains(OidcScopes.PHONE)) {
			copyMatchingClaims(sourceClaims, PHONE_CLAIMS, targetClaims);
		}
	}

	private static void copyMatchingClaims(
			Map<String, Object> sourceClaims,
			Set<String> claimNames,
			Map<String, Object> targetClaims
	) {
		for (String claimName : claimNames) {
			Object value = sourceClaims.get(claimName);
			if (value != null) {
				targetClaims.put(claimName, value);
			}
		}
	}

	private static @Nullable ResolvedUserPrincipal resolveUserPrincipal(
			OAuth2Authorization authorization,
			UserService userService
	) {
		Object principalAttr = authorization.getAttribute(Principal.class.getName());
		if (principalAttr instanceof Authentication authentication
				&& authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return new ResolvedUserPrincipal(userDetails.getRealmId(), userDetails.getUserId());
		}
		return RealmContext.currentOptional()
				.flatMap(realm -> userService.findByUsername(realm.id(), authorization.getPrincipalName())
						.map(user -> new ResolvedUserPrincipal(realm.id(), user.id())))
				.orElse(null);
	}

	private static boolean resolveClientIncludesGroups(
			UUID realmId,
			String registeredClientId,
			OAuth2ClientService clientService
	) {
		if (registeredClientId == null || registeredClientId.isBlank()) {
			return false;
		}
		try {
			UUID clientUuid = UUID.fromString(registeredClientId);
			return clientService.findById(realmId, clientUuid)
					.map(OAuth2Client::includeGroupsClaim)
					.orElse(false);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
	}

	private record ResolvedUserPrincipal(UUID realmId, UUID userId) {
	}

	private static RequestMatcher createHtmlRequestMatcher() {
		MediaTypeRequestMatcher requestMatcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
		requestMatcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
		return requestMatcher;
	}

	private static final class RealmConsentRedirectFilter extends OncePerRequestFilter {

		private static final String CONSENT_PATH = "/oauth2/consent";

		@Override
		protected void doFilterInternal(
				HttpServletRequest request,
				HttpServletResponse response,
				FilterChain filterChain
		) throws ServletException, IOException {
			Realm realm = RealmContext.currentOptional().orElse(null);
			String path = request.getRequestURI().substring(request.getContextPath().length());
			if (realm == null || !path.endsWith("/oauth2/authorize")) {
				filterChain.doFilter(request, response);
				return;
			}
			String expectedConsentPath = request.getContextPath() + CONSENT_PATH;
			String realmConsentPath = request.getContextPath() + "/realms/" + realm.name() + CONSENT_PATH;
			HttpServletResponseWrapper wrapper = new HttpServletResponseWrapper(response) {
				@Override
				public void sendRedirect(String location) throws IOException {
					super.sendRedirect(rewriteConsentRedirect(location, request, expectedConsentPath, realmConsentPath));
				}
			};
			filterChain.doFilter(request, wrapper);
		}

		private static String rewriteConsentRedirect(
				String location,
				HttpServletRequest request,
				String expectedConsentPath,
				String realmConsentPath
		) {
			if (location == null || location.isBlank()) {
				return location;
			}
			try {
				URI uri = URI.create(location);
				if (uri.getHost() != null && !uri.getHost().equalsIgnoreCase(request.getServerName())) {
					return location;
				}
				if (!expectedConsentPath.equals(uri.getRawPath())) {
					return location;
				}
				StringBuilder rewritten = new StringBuilder();
				if (uri.getScheme() != null && uri.getRawAuthority() != null) {
					rewritten.append(uri.getScheme()).append("://").append(uri.getRawAuthority());
				}
				rewritten.append(realmConsentPath);
				if (uri.getRawQuery() != null) {
					rewritten.append('?').append(uri.getRawQuery());
				}
				return rewritten.toString();
			}
			catch (IllegalArgumentException ex) {
				return location;
			}
		}

	}

}
