package com.yigitucun.warden.security.infrastructure;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
@ImportRuntimeHints(WardenRuntimeHints.class)
public class SecurityConfiguration {

	private static final String ADMIN_AUTHORITY = "ROLE_" + Role.ADMIN_ROLE_NAME;
	public static final String CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
					+ "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";
	public static final String PERMISSIONS_POLICY =
			"geolocation=(), microphone=(), camera=(), payment=(), usb=()";

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http, RealmService realmService) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						.requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
						.requestMatchers("/css/**", "/js/**", "/fonts/**", "/images/**").permitAll()
						.requestMatchers("/realms/{realm}/login").permitAll()
						.requestMatchers("/admin", "/admin/**").access((authenticationSupplier, context) ->
								new AuthorizationDecision(isMasterAdmin(authenticationSupplier.get(), realmService))
						)
						.anyRequest().authenticated()
				)
				.formLogin(form -> form
						.loginPage("/realms/{realm}/login")
						.loginProcessingUrl("/realms/{realm}/login")
						.failureHandler((request, response, exception) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?error");
						})
				)
				.logout(logout -> logout
						.logoutUrl("/realms/{realm}/logout")
						.logoutSuccessHandler((request, response, authentication) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?logout");
						})
				)
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint((request, response, authException) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login");
						})
				)
				.headers(headers -> headers
						.contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
						.referrerPolicy(referrer -> referrer
								.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
						.contentTypeOptions(Customizer.withDefaults())
						.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
						.permissionsPolicyHeader(permissions -> permissions.policy(PERMISSIONS_POLICY))
				)
				.sessionManagement(session -> session
						.sessionFixation(SessionManagementConfigurer.SessionFixationConfigurer::changeSessionId)
				);

		return http.build();
	}

	private static boolean isMasterAdmin(Authentication authentication, RealmService realmService) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return false;
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return false;
		}
		boolean hasAdminRole = authentication.getAuthorities().stream()
				.anyMatch(authority -> ADMIN_AUTHORITY.equals(authority.getAuthority()));
		if (!hasAdminRole) {
			return false;
		}
		return realmService.findByName(Realm.MASTER_NAME)
				.map(master -> master.id().equals(userDetails.getRealmId()))
				.orElse(false);
	}

	private static String currentRealmNameOrMaster() {
		return RealmContext.currentOptional()
				.map(Realm::name)
				.orElse(Realm.MASTER_NAME);
	}

}
