package com.yigitucun.warden.scim.infrastructure;

import com.yigitucun.warden.attackprotection.filter.IpBlockEnforcementFilter;
import com.yigitucun.warden.ratelimit.filter.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.scim.application.ScimTokenService;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(ScimRuntimeHints.class)
@Configuration(proxyBeanMethods = false)
public class ScimSecurityConfiguration {

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE + 6)
	SecurityFilterChain scimSecurityFilterChain(
			HttpSecurity http,
			ScimTokenService scimTokenService,
			RealmService realmService,
			RateLimitingFilter rateLimitingFilter,
			IpBlockEnforcementFilter ipBlockEnforcementFilter
	) throws Exception {
		AuthenticationEntryPoint entryPoint = (request, response, authException) ->
				ScimErrorResponseWriter.writeError(
						response,
						HttpServletResponse.SC_UNAUTHORIZED,
						null,
						"Authentication is required to access this SCIM resource."
				);
		AccessDeniedHandler accessDeniedHandler = (request, response, accessDeniedException) ->
				ScimErrorResponseWriter.writeError(
						response,
						HttpServletResponse.SC_FORBIDDEN,
						null,
						"Access to this SCIM resource is denied."
				);

		http
				.securityMatcher("/realms/{realm}/scim/v2", "/realms/{realm}/scim/v2/**")
				.csrf(csrf -> csrf.ignoringRequestMatchers("/realms/{realm}/scim/v2", "/realms/{realm}/scim/v2/**"))
				.httpBasic(AbstractHttpConfigurer::disable)
				.formLogin(AbstractHttpConfigurer::disable)
				.logout(AbstractHttpConfigurer::disable)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
				.addFilterBefore(rateLimitingFilter, SecurityContextHolderFilter.class)
				.addFilterBefore(ipBlockEnforcementFilter, SecurityContextHolderFilter.class)
				.addFilterBefore(
						new ScimBearerTokenAuthenticationFilter(scimTokenService, realmService),
						AnonymousAuthenticationFilter.class
				)
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint(entryPoint)
						.accessDeniedHandler(accessDeniedHandler)
				)
				.headers(headers -> headers
						.contentTypeOptions(Customizer.withDefaults())
						.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
						.referrerPolicy(referrer -> referrer
								.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
				)
				.authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated());

		return http.build();
	}

}
