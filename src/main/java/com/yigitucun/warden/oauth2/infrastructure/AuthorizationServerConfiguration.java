package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Set;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfiguration {

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) throws Exception {
		PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
		RequestMatcher oauth2RealmEndpoints = new OrRequestMatcher(
				paths.matcher("/realms/{realm}/oauth2/**"),
				paths.matcher("/realms/{realm}/.well-known/**"),
				paths.matcher("/realms/{realm}/userinfo"),
				paths.matcher("/realms/{realm}/connect/**")
		);

		http.oauth2AuthorizationServer(authorizationServer -> {
			authorizationServer.oidc(Customizer.withDefaults());
			RequestMatcher endpointsMatcher = authorizationServer.getEndpointsMatcher();
			RequestMatcher realmEndpointsMatcher = new AndRequestMatcher(oauth2RealmEndpoints, endpointsMatcher);
			http.securityMatcher(realmEndpointsMatcher);
		});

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

	private static RequestMatcher createHtmlRequestMatcher() {
		MediaTypeRequestMatcher requestMatcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
		requestMatcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
		return requestMatcher;
	}

}
