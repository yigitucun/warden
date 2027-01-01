package com.yigitucun.warden.security.infrastructure;

import java.util.Locale;
import java.util.Map;

import com.yigitucun.warden.security.filter.UserSessionRevocationFilter;
import com.yigitucun.warden.security.filter.MfaEnforcementFilter;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.filter.IpBlockEnforcementFilter;
import com.yigitucun.warden.attackprotection.filter.TurnstileLoginFilter;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.ratelimit.filter.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.AdminAccessService;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.web.HtmxRedirectSupport;
import com.yigitucun.warden.web.SafeRedirectValidator;
import com.yigitucun.warden.web.SecurityHeaderConstants;
import com.yigitucun.warden.security.application.WardenUserDetailsPasswordService;
import com.yigitucun.warden.security.application.WardenUserDetailsService;
import com.yigitucun.warden.security.domain.EmailNotVerifiedException;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpSession;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationEventPublisher;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.DefaultAuthenticationEventPublisher;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.authentication.event.AuthenticationFailureDisabledEvent;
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
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(SecurityRuntimeHints.class)
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityConfiguration {

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE + 1)
	SecurityFilterChain staticResourcesSecurityFilterChain(HttpSecurity http) throws Exception {
		http
				.securityMatcher("/css/**", "/js/**", "/fonts/**", "/images/**", "/favicon.svg")
				.authorizeHttpRequests(authorize -> authorize
						.requestMatchers(HttpMethod.GET, "/css/**", "/js/**", "/fonts/**", "/images/**", "/favicon.svg").permitAll()
						.requestMatchers(HttpMethod.HEAD, "/css/**", "/js/**", "/fonts/**", "/images/**", "/favicon.svg").permitAll()
						.anyRequest().denyAll()
				)
				.httpBasic(AbstractHttpConfigurer::disable)
				.formLogin(AbstractHttpConfigurer::disable)
				.logout(AbstractHttpConfigurer::disable)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
				.headers(headers -> headers
						.cacheControl(HeadersConfigurer.CacheControlConfig::disable)
						.contentTypeOptions(Customizer.withDefaults())
				);
		return http.build();
	}

	@Bean
	DaoAuthenticationProvider daoAuthenticationProvider(
			WardenUserDetailsService userDetailsService,
			WardenUserDetailsPasswordService userDetailsPasswordService,
			PasswordEncoder passwordEncoder
	) {
		DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
		provider.setPasswordEncoder(passwordEncoder);
		provider.setUserDetailsPasswordService(userDetailsPasswordService);
		provider.setPostAuthenticationChecks(user -> {
			if (!user.isCredentialsNonExpired()) {
				throw new CredentialsExpiredException("User credentials have expired");
			}
			if (user instanceof WardenUserDetails wardenUser && wardenUser.isEmailVerificationPending()) {
				throw new EmailNotVerifiedException("Email not verified");
			}
		});
		return provider;
	}

	@Bean
	AuthenticationEventPublisher authenticationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
		DefaultAuthenticationEventPublisher publisher = new DefaultAuthenticationEventPublisher(applicationEventPublisher);
		publisher.setAdditionalExceptionMappings(Map.of(
				EmailNotVerifiedException.class, AuthenticationFailureDisabledEvent.class
		));
		return publisher;
	}

	@Bean
	RequestCache wardenRequestCache() {
		HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
		PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
		RequestMatcher ignoredPaths = new OrRequestMatcher(
				paths.matcher("/.well-known/**"),
				paths.matcher("/favicon.ico"),
				paths.matcher("/robots.txt"),
				paths.matcher("/error"),
				paths.matcher("/error/**")
		);
		RequestMatcher htmlNavigationMatcher = request -> {
			if (!"GET".equalsIgnoreCase(request.getMethod())) {
				return false;
			}
			if (request.getHeader("HX-Request") != null) {
				return false;
			}
			if ("XMLHttpRequest".equalsIgnoreCase(request.getHeader("X-Requested-With"))) {
				return false;
			}
			String accept = request.getHeader("Accept");
			if (accept != null && !accept.isBlank()) {
				String lower = accept.toLowerCase(Locale.ROOT);
				if (lower.contains("application/json") && !lower.contains("text/html")) {
					return false;
				}
			}
			return true;
		};
		requestCache.setRequestMatcher(new AndRequestMatcher(
				htmlNavigationMatcher,
				new NegatedRequestMatcher(ignoredPaths)
		));
		return requestCache;
	}

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE + 5)
	SecurityFilterChain wellKnownAppLinksSecurityFilterChain(HttpSecurity http) throws Exception {
		http
				.securityMatcher("/.well-known/apple-app-site-association", "/.well-known/assetlinks.json")
				.authorizeHttpRequests(authorize -> authorize
						.requestMatchers(HttpMethod.GET, "/.well-known/apple-app-site-association", "/.well-known/assetlinks.json").permitAll()
						.requestMatchers(HttpMethod.HEAD, "/.well-known/apple-app-site-association", "/.well-known/assetlinks.json").permitAll()
						.anyRequest().denyAll()
				)
				.httpBasic(AbstractHttpConfigurer::disable)
				.formLogin(AbstractHttpConfigurer::disable)
				.logout(AbstractHttpConfigurer::disable)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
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
			EmailMfaService emailMfaService,
			PasskeyService passkeyService,
			LoginCompletionService loginCompletionService,
			AdminAccessService adminAccessService,
			RateLimitingFilter rateLimitingFilter,
			IpBlockEnforcementFilter ipBlockEnforcementFilter,
			TurnstileLoginFilter turnstileLoginFilter,
			AttackProtectionPolicyService attackProtectionPolicyService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			ClientConnectionService clientConnectionService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			RequestCache wardenRequestCache
	) throws Exception {
		http
				.requestCache(cache -> cache.requestCache(wardenRequestCache))
				.authorizeHttpRequests(authorize -> authorize
						.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
						.requestMatchers("/error").permitAll()
						.requestMatchers("/actuator/health", "/actuator/health/**", "/actuator/prometheus").permitAll()
						.requestMatchers("/css/**", "/js/**", "/fonts/**", "/images/**").permitAll()
						.requestMatchers(
								"/realms/{realm}/branding.css",
								"/realms/{realm}/branding/theme.css",
								"/realms/{realm}/organizations/{orgId}/branding.css",
								"/realms/{realm}/outpost/auth",
								"/realms/{realm}/login",
								"/realms/{realm}/login/discover",
								"/realms/{realm}/login/discover/reset",
								"/realms/{realm}/login/email",
								"/realms/{realm}/login/email/verify",
								"/realms/{realm}/login/email/resend",
								"/realms/{realm}/login/magic",
								"/realms/{realm}/login/organization",
								"/realms/{realm}/login/organization/clear",
								"/realms/{realm}/login/mfa",
								"/realms/{realm}/login/mfa/email/send",
								"/realms/{realm}/login/mfa/webauthn/options",
								"/realms/{realm}/login/mfa/webauthn/verify",
								"/realms/{realm}/login/passkey/options",
								"/realms/{realm}/login/passkey/verify",
								"/realms/{realm}/bot-challenge",
								"/realms/{realm}/broker/{alias}/login",
								"/realms/{realm}/broker/{alias}/callback",
								"/realms/{realm}/register",
								"/realms/{realm}/waitlist",
								"/realms/{realm}/invitations/accept",
								"/realms/{realm}/verify-email",
								"/realms/{realm}/verify-email/code",
								"/realms/{realm}/resend-verification",
								"/realms/{realm}/forgot-password",
								"/realms/{realm}/reset-password"
						).permitAll()
						.requestMatchers("/admin", "/admin/**").access((authenticationSupplier, context) ->
								new AuthorizationDecision(adminAccessService.authorizeAdminRequest(
										authenticationSupplier.get(), context.getRequest()))
						)
						.requestMatchers(
								"/realms/{realm}/account",
								"/realms/{realm}/account/**",
								"/realms/{realm}/oauth2/consent",
								"/realms/{realm}/oauth2/callback-confirmation",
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
						.successHandler((request, response, authentication) -> {
							LoginCompletionResult result = loginCompletionService.completeFormLogin(
									authentication, request, response);
							String redirectTarget = SafeRedirectValidator.resolvePostLoginRedirect(
									result.targetUrl(),
									result.externalRedirect(),
									request.getContextPath() + "/"
							);
							response.sendRedirect(redirectTarget);
						})
						.failureHandler((request, response, exception) -> {
							var overloaded = PasswordHashingOverloadFilter.findOverloadedException(exception);
							if (overloaded != null) {
								throw overloaded;
							}
							String realmName = currentRealmNameOrMaster();
							boolean preventEnumeration = RealmContext.currentOptional()
									.map(realm -> attackProtectionSettingsService.getOrDefaults(realm.id()).preventUserEnumeration())
									.orElse(false);
							String errorQuery = (!preventEnumeration && exception instanceof EmailNotVerifiedException)
									? "error=email_unverified"
									: "error";
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?" + errorQuery);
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
				.addFilterBefore(ipBlockEnforcementFilter, SecurityContextHolderFilter.class)
				.addFilterBefore(turnstileLoginFilter, UsernamePasswordAuthenticationFilter.class)
				.addFilterBefore(
						new ClientConnectionLoginFilter(clientConnectionService, auditLogService, securityEventRecorder),
						TurnstileLoginFilter.class
				)
				.addFilterAfter(
						new DeviceVerificationRealmPrincipalFilter(wardenRequestCache),
						SecurityContextHolderFilter.class
				)
				.addFilterAfter(new UserSessionRevocationFilter(userSessionService), DeviceVerificationRealmPrincipalFilter.class)
				.addFilterAfter(new MfaEnforcementFilter(realmService, totpMfaService, emailMfaService, passkeyService, adminAccessService), UserSessionRevocationFilter.class)
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint((request, response, authException) -> {
							String realmName = currentRealmNameOrMaster();
							HtmxRedirectSupport.sendRedirect(
									request, response, request.getContextPath() + "/realms/" + realmName + "/login");
						})
				)
				.headers(headers -> headers
						.addHeaderWriter(new WardenCspHeaderWriter(attackProtectionPolicyService, attackProtectionSettingsService))
						.referrerPolicy(referrer -> referrer
								.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
						.contentTypeOptions(Customizer.withDefaults())
						.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
						.permissionsPolicyHeader(permissions -> permissions.policy(SecurityHeaderConstants.PERMISSIONS_POLICY))
				)
				.sessionManagement(session -> session
						.sessionFixation(SessionManagementConfigurer.SessionFixationConfigurer::changeSessionId)
				);

		return http.build();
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

	/**
	 * Treats a principal authenticated in a different realm as unauthenticated on
	 * {@code /realms/{realm}/oauth2/device_verification}, preserving the GET request
	 * (including {@code ?user_code=...}) in {@link RequestCache} without invalidating
	 * the user's session in their home realm.
	 */
	private static final class DeviceVerificationRealmPrincipalFilter extends OncePerRequestFilter {

		private final RequestMatcher matcher =
				PathPatternRequestMatcher.withDefaults().matcher("/realms/{realm}/oauth2/device_verification");
		private final RequestCache requestCache;

		private DeviceVerificationRealmPrincipalFilter(RequestCache requestCache) {
			this.requestCache = requestCache;
		}

		@Override
		protected boolean shouldNotFilter(jakarta.servlet.http.HttpServletRequest request) {
			return !this.matcher.matches(request);
		}

		@Override
		protected void doFilterInternal(
				jakarta.servlet.http.HttpServletRequest request,
				jakarta.servlet.http.HttpServletResponse response,
				jakarta.servlet.FilterChain filterChain
		) throws jakarta.servlet.ServletException, java.io.IOException {
			Realm realm = RealmContext.currentOptional().orElse(null);
			Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
			if (realm != null
					&& authentication != null
					&& authentication.isAuthenticated()
					&& authentication.getPrincipal() instanceof WardenUserDetails userDetails
					&& !realm.id().equals(userDetails.getRealmId())) {
				SecurityContextHolder.clearContext();
				if ("GET".equalsIgnoreCase(request.getMethod())) {
					this.requestCache.saveRequest(request, response);
				}
				HtmxRedirectSupport.sendRedirect(
						request, response, request.getContextPath() + "/realms/" + realm.name() + "/login");
				return;
			}
			filterChain.doFilter(request, response);
		}

	}

}
