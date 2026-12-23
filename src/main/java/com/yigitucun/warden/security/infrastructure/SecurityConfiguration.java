package com.yigitucun.warden.security.infrastructure;

import java.time.Instant;

import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.web.ForwardAuthController;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.ratelimit.web.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpSession;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
@ImportRuntimeHints(WardenRuntimeHints.class)
public class SecurityConfiguration {

	private static final String ADMIN_AUTHORITY = "ROLE_" + Role.ADMIN_ROLE_NAME;
	public static final String CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
					+ "font-src 'self'; img-src 'self' data: https:; connect-src 'self'; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";
	public static final String PERMISSIONS_POLICY =
			"geolocation=(), microphone=(), camera=(), payment=(), usb=()";

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE + 1)
	SecurityFilterChain staticResourcesSecurityFilterChain(HttpSecurity http) throws Exception {
		http
				.securityMatcher("/css/**", "/js/**", "/fonts/**", "/images/**", "/favicon.svg")
				.authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
				.csrf(AbstractHttpConfigurer::disable)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.headers(headers -> headers
						.cacheControl(HeadersConfigurer.CacheControlConfig::disable)
						.contentTypeOptions(Customizer.withDefaults())
				);
		return http.build();
	}

	@Bean
	SecurityFilterChain securityFilterChain(
			HttpSecurity http,
			RealmService realmService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			RealmForwardAuthService realmForwardAuthService,
			RateLimitingFilter rateLimitingFilter
	) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
						.requestMatchers("/error").permitAll()
						.requestMatchers("/actuator/health", "/actuator/health/**", "/actuator/prometheus").permitAll()
						.requestMatchers("/css/**", "/js/**", "/fonts/**", "/images/**").permitAll()
						.requestMatchers(
								"/realms/{realm}/branding.css",
								"/realms/{realm}/outpost/auth",
								"/realms/{realm}/login",
								"/realms/{realm}/login/mfa",
								"/realms/{realm}/broker/{alias}/login",
								"/realms/{realm}/broker/{alias}/callback",
								"/realms/{realm}/register",
								"/realms/{realm}/verify-email",
								"/realms/{realm}/forgot-password",
								"/realms/{realm}/reset-password"
						).permitAll()
						.requestMatchers("/admin", "/admin/**").access((authenticationSupplier, context) ->
								new AuthorizationDecision(isMasterAdmin(authenticationSupplier.get(), realmService))
						)
						.requestMatchers(
								"/realms/{realm}/account",
								"/realms/{realm}/account/**",
								"/realms/{realm}/oauth2/consent",
								"/realms/{realm}/oauth2/device_verification"
						)
						.access((authenticationSupplier, context) ->
								new AuthorizationDecision(matchesCurrentRealm(authenticationSupplier.get()))
						)
						.anyRequest().authenticated()
				)
				.formLogin(form -> form
						.loginPage("/realms/{realm}/login")
						.loginProcessingUrl("/realms/{realm}/login")
						.successHandler(sessionTrackingSuccessHandler(
								realmService, userSessionService, totpMfaService, realmForwardAuthService))
						.failureHandler((request, response, exception) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?error");
						})
				)
				.logout(logout -> logout
						.logoutUrl("/realms/{realm}/logout")
						.invalidateHttpSession(false)
						.addLogoutHandler((request, response, authentication) -> {
							HttpSession session = request.getSession(false);
							if (session != null) {
								userSessionService.revokeBySessionId(session.getId());
								try {
									session.invalidate();
								}
								catch (IllegalStateException ignored) {
									// Session already invalidated
								}
							}
						})
						.logoutSuccessHandler((request, response, authentication) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?logout");
						})
				)
				.addFilterBefore(rateLimitingFilter, SecurityContextHolderFilter.class)
				.addFilterAfter(new UserSessionRevocationFilter(userSessionService), SecurityContextHolderFilter.class)
				.addFilterAfter(new MfaEnforcementFilter(realmService, totpMfaService), UserSessionRevocationFilter.class)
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

	private static AuthenticationSuccessHandler sessionTrackingSuccessHandler(
			RealmService realmService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			RealmForwardAuthService realmForwardAuthService
	) {
		SavedRequestAwareAuthenticationSuccessHandler delegate = new SavedRequestAwareAuthenticationSuccessHandler();
		SecurityContextRepository securityContextRepository = new DelegatingSecurityContextRepository(
				new RequestAttributeSecurityContextRepository(),
				new HttpSessionSecurityContextRepository()
		);
		return (request, response, authentication) -> {
			if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
				Realm realm = realmService.findById(userDetails.getRealmId())
						.orElseGet(() -> RealmContext.currentOptional().orElse(null));
				String realmName = realm != null ? realm.name() : currentRealmNameOrMaster();
				String validatedForwardAuthRedirect = realmForwardAuthService.validateReturnUrlForRealm(
						userDetails.getRealmId(),
						request.getParameter(ForwardAuthController.REDIRECT_PARAM)
				);

				if (totpMfaService.isMfaEnabled(userDetails.getRealmId(), userDetails.getUserId())) {
					SecurityContextHolder.clearContext();
					securityContextRepository.saveContext(SecurityContextHolder.createEmptyContext(), request, response);

					HttpSession session = request.getSession(true);
					session.setAttribute(
							PendingMfaAuthentication.SESSION_ATTRIBUTE,
							PendingMfaAuthentication.create(
									userDetails.getRealmId(),
									realmName,
									userDetails.getUserId(),
									userDetails.getUsername(),
									Instant.now()
							)
					);
					response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login/mfa");
					return;
				}

				HttpSession session = request.getSession(false);
				if (session != null) {
					userSessionService.recordSession(
							userDetails.getRealmId(),
							userDetails.getUserId(),
							session.getId(),
							request.getRemoteAddr(),
							request.getHeader("User-Agent")
					);
				}

				if (realm != null && realm.mfaRequired()) {
					response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/account/security?mfaRequired");
					return;
				}

				if (validatedForwardAuthRedirect != null) {
					response.sendRedirect(validatedForwardAuthRedirect);
					return;
				}
			}
			delegate.onAuthenticationSuccess(request, response, authentication);
		};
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

	private static boolean matchesCurrentRealm(Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return false;
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return false;
		}
		return RealmContext.currentOptional()
				.map(realm -> realm.id().equals(userDetails.getRealmId()))
				.orElse(false);
	}

	private static String currentRealmNameOrMaster() {
		return RealmContext.currentOptional()
				.map(Realm::name)
				.orElse(Realm.MASTER_NAME);
	}

}
