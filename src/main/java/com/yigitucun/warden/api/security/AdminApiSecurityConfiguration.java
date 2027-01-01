package com.yigitucun.warden.api.security;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

import com.yigitucun.warden.attackprotection.filter.IpBlockEnforcementFilter;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.ratelimit.filter.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(AdminApiRuntimeHints.class)
@Configuration(proxyBeanMethods = false)
public class AdminApiSecurityConfiguration {

	private static final JsonMapper PROBLEM_JSON_MAPPER = JsonMapper.builder().build();
	public static final String SWAGGER_UI_CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
					+ "font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE + 2)
	SecurityFilterChain adminApiSecurityFilterChain(
			HttpSecurity http,
			RealmService realmService,
			JwkKeyService jwkKeyService,
			OAuth2ClientService clientService,
			RateLimitingFilter rateLimitingFilter,
			IpBlockEnforcementFilter ipBlockEnforcementFilter
	) throws Exception {
		AdminApiJwtDecoder jwtDecoder = new AdminApiJwtDecoder(realmService, jwkKeyService, clientService);
		JwtAuthenticationConverter jwtAuthConverter = createJwtAuthenticationConverter();
		AuthenticationEntryPoint entryPoint = problemDetailAuthenticationEntryPoint();
		AccessDeniedHandler accessDeniedHandler = problemDetailAccessDeniedHandler();

		http
				.securityMatcher("/api/v1/**")
				.csrf(AbstractHttpConfigurer::disable)
				.httpBasic(AbstractHttpConfigurer::disable)
				.formLogin(AbstractHttpConfigurer::disable)
				.logout(AbstractHttpConfigurer::disable)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
				.addFilterBefore(rateLimitingFilter, SecurityContextHolderFilter.class)
				.addFilterBefore(ipBlockEnforcementFilter, SecurityContextHolderFilter.class)
				.oauth2ResourceServer(resourceServer -> resourceServer
						.jwt(jwt -> jwt
								.decoder(jwtDecoder)
								.jwtAuthenticationConverter(jwtAuthConverter)
						)
						.authenticationEntryPoint(entryPoint)
						.accessDeniedHandler(accessDeniedHandler)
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
				.authorizeHttpRequests(authorize -> authorize
						// Global realm listing / creation: master realm token only
						.requestMatchers(HttpMethod.GET, "/api/v1/realms")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_READ))
						.requestMatchers(HttpMethod.HEAD, "/api/v1/realms")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_READ))
						.requestMatchers(HttpMethod.POST, "/api/v1/realms")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_WRITE))
						// Realm deletion: master realm token only
						.requestMatchers(HttpMethod.DELETE, "/api/v1/realms/{realm}")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_WRITE))
						// Delegated realm admin management: master realm token only
						.requestMatchers(HttpMethod.GET, "/api/v1/realms/{realm}/delegated-admins", "/api/v1/realms/{realm}/delegated-admins/**")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_READ))
						.requestMatchers(HttpMethod.HEAD, "/api/v1/realms/{realm}/delegated-admins", "/api/v1/realms/{realm}/delegated-admins/**")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_READ))
						.requestMatchers(HttpMethod.POST, "/api/v1/realms/{realm}/delegated-admins", "/api/v1/realms/{realm}/delegated-admins/**")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_WRITE))
						.requestMatchers(HttpMethod.PUT, "/api/v1/realms/{realm}/delegated-admins/**")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_WRITE))
						.requestMatchers(HttpMethod.PATCH, "/api/v1/realms/{realm}/delegated-admins/**")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_WRITE))
						.requestMatchers(HttpMethod.DELETE, "/api/v1/realms/{realm}/delegated-admins/**")
						.access((auth, ctx) -> authorizeMasterOnly(auth, AdminApiScopes.AUTHORITY_WRITE))
						// Realm-scoped read operations
						.requestMatchers(HttpMethod.GET, "/api/v1/realms/{realm}", "/api/v1/realms/{realm}/**")
						.access((auth, ctx) -> authorizeRealmScoped(auth, ctx, AdminApiScopes.AUTHORITY_READ))
						.requestMatchers(HttpMethod.HEAD, "/api/v1/realms/{realm}", "/api/v1/realms/{realm}/**")
						.access((auth, ctx) -> authorizeRealmScoped(auth, ctx, AdminApiScopes.AUTHORITY_READ))
						// Realm-scoped write operations
						.requestMatchers(HttpMethod.POST, "/api/v1/realms/{realm}/**")
						.access((auth, ctx) -> authorizeRealmScoped(auth, ctx, AdminApiScopes.AUTHORITY_WRITE))
						.requestMatchers(HttpMethod.PUT, "/api/v1/realms/{realm}/**")
						.access((auth, ctx) -> authorizeRealmScoped(auth, ctx, AdminApiScopes.AUTHORITY_WRITE))
						.requestMatchers(HttpMethod.PATCH, "/api/v1/realms/{realm}", "/api/v1/realms/{realm}/**")
						.access((auth, ctx) -> authorizeRealmScoped(auth, ctx, AdminApiScopes.AUTHORITY_WRITE))
						.requestMatchers(HttpMethod.DELETE, "/api/v1/realms/{realm}/**")
						.access((auth, ctx) -> authorizeRealmScoped(auth, ctx, AdminApiScopes.AUTHORITY_WRITE))
						.anyRequest().denyAll()
				);

		return http.build();
	}

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE + 3)
	SecurityFilterChain openApiDocsSecurityFilterChain(HttpSecurity http) throws Exception {
		http
				.securityMatcher("/v3/api-docs", "/v3/api-docs/**")
				.csrf(AbstractHttpConfigurer::disable)
				.httpBasic(AbstractHttpConfigurer::disable)
				.formLogin(AbstractHttpConfigurer::disable)
				.logout(AbstractHttpConfigurer::disable)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
				.headers(headers -> headers
						.contentTypeOptions(Customizer.withDefaults())
						.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
						.referrerPolicy(referrer -> referrer
								.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
				)
				.authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll());
		return http.build();
	}

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE + 4)
	SecurityFilterChain swaggerUiSecurityFilterChain(HttpSecurity http) throws Exception {
		http
				.securityMatcher("/swagger-ui.html", "/swagger-ui/**")
				.csrf(AbstractHttpConfigurer::disable)
				.httpBasic(AbstractHttpConfigurer::disable)
				.formLogin(AbstractHttpConfigurer::disable)
				.logout(AbstractHttpConfigurer::disable)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
				.headers(headers -> headers
						.contentSecurityPolicy(csp -> csp.policyDirectives(SWAGGER_UI_CONTENT_SECURITY_POLICY))
						.contentTypeOptions(Customizer.withDefaults())
						.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
						.referrerPolicy(referrer -> referrer
								.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
				)
				.authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll());
		return http.build();
	}

	private static JwtAuthenticationConverter createJwtAuthenticationConverter() {
		JwtGrantedAuthoritiesConverter authoritiesConverter = new JwtGrantedAuthoritiesConverter();
		authoritiesConverter.setAuthorityPrefix(AdminApiScopes.AUTHORITY_PREFIX);
		JwtAuthenticationConverter authenticationConverter = new JwtAuthenticationConverter();
		authenticationConverter.setJwtGrantedAuthoritiesConverter(authoritiesConverter);
		return authenticationConverter;
	}

	private static AuthorizationDecision authorizeMasterOnly(
			Supplier<? extends Authentication> authenticationSupplier,
			String requiredAuthority
	) {
		Authentication authentication = authenticationSupplier.get();
		if (!hasAuthority(authentication, requiredAuthority)) {
			return new AuthorizationDecision(false);
		}
		return new AuthorizationDecision(
				AdminApiPrincipal.from(authentication)
						.map(AdminApiPrincipal::masterRealm)
						.orElse(false)
		);
	}

	private static AuthorizationDecision authorizeRealmScoped(
			Supplier<? extends Authentication> authenticationSupplier,
			RequestAuthorizationContext context,
			String requiredAuthority
	) {
		Authentication authentication = authenticationSupplier.get();
		if (!hasAuthority(authentication, requiredAuthority)) {
			return new AuthorizationDecision(false);
		}
		String targetRealm = context.getVariables().get("realm");
		return new AuthorizationDecision(
				AdminApiPrincipal.from(authentication)
						.map(principal -> principal.canAccessRealm(targetRealm))
						.orElse(false)
		);
	}

	private static boolean hasAuthority(Authentication authentication, String requiredAuthority) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return false;
		}
		return authentication.getAuthorities().stream()
				.anyMatch(authority -> requiredAuthority.equals(authority.getAuthority()));
	}

	private static AuthenticationEntryPoint problemDetailAuthenticationEntryPoint() {
		return (request, response, authException) -> writeProblemDetail(
				request,
				response,
				HttpStatus.UNAUTHORIZED,
				"Unauthorized",
				"Authentication is required to access this resource."
		);
	}

	private static AccessDeniedHandler problemDetailAccessDeniedHandler() {
		return (request, response, accessDeniedException) -> writeProblemDetail(
				request,
				response,
				HttpStatus.FORBIDDEN,
				"Forbidden",
				"Insufficient scope or realm permissions to access this resource."
		);
	}

	private static void writeProblemDetail(
			HttpServletRequest request,
			HttpServletResponse response,
			HttpStatus status,
			String title,
			String detail
	) throws IOException {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
		problem.setTitle(title);
		problem.setInstance(URI.create(request.getRequestURI()));

		response.setStatus(status.value());
		response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		if (status == HttpStatus.UNAUTHORIZED) {
			response.setHeader("WWW-Authenticate", "Bearer realm=\"warden\"");
		}
		PROBLEM_JSON_MAPPER.writeValue(response.getWriter(), problem);
	}

}
