# Spring Boot Quickstart (OAuth2 Client & Resource Server)

This guide covers both common Spring Boot integrations with Warden:

1. **Part 1 — OAuth2 / OIDC Client**: Server-side web application using `spring-boot-starter-oauth2-client` with RP-Initiated Logout.
2. **Part 2 — OAuth2 Resource Server**: Stateless API validating Warden JWT access tokens (`RS256`, `ES256`, `EdDSA`), verifying RFC 8707 `aud`, and mapping Warden claims (`roles`, `permissions`, `org_roles`) to Spring Security authorities.

## Warden Endpoint Reference

| Purpose | URL |
| --- | --- |
| Issuer | `http://localhost:8080/realms/<realm>` |
| OIDC Discovery | `http://localhost:8080/realms/<realm>/.well-known/openid-configuration` |
| RFC 8414 Metadata | `http://localhost:8080/.well-known/oauth-authorization-server/realms/<realm>` |
| JWKS | `http://localhost:8080/realms/<realm>/oauth2/jwks` |
| Token | `http://localhost:8080/realms/<realm>/oauth2/token` |
| UserInfo | `http://localhost:8080/realms/<realm>/userinfo` |
| RP-Initiated Logout | `http://localhost:8080/realms/<realm>/connect/logout` |

---

## Part 1: Spring Boot OAuth2 / OIDC Client

### 1.1 Create a `Regular Web` Client in Warden

- **Application Type**: `Regular Web` (`REGULAR_WEB`)
- **Grant Type**: `authorization_code` (optionally `refresh_token`)
- **Authentication Method**: `client_secret_basic`
- **Redirect URI**: `http://localhost:8081/login/oauth2/code/warden`
- **Post-Logout Redirect URI**: `http://localhost:8081`
- **Scopes**: `openid`, `profile`, `email`

### 1.2 Dependency

```kotlin
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-oauth2-client")
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-web")
}
```

### 1.3 `application.yaml`

```yaml
server:
  port: 8081

spring:
  security:
    oauth2:
      client:
        registration:
          warden:
            provider: warden
            client-id: ${WARDEN_CLIENT_ID}
            client-secret: ${WARDEN_CLIENT_SECRET}
            scope: openid,profile,email
            redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
        provider:
          warden:
            issuer-uri: http://localhost:8080/realms/acme
```

Spring Security discovers the authorization, token, JWKS (`/oauth2/jwks`), userinfo (`/userinfo`), and `end_session_endpoint` (`/connect/logout`) URLs automatically from `<issuer-uri>/.well-known/openid-configuration`.

### 1.4 Security Configuration with RP-Initiated Logout

```java
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;

@Configuration
public class ClientSecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            ClientRegistrationRepository clientRegistrationRepository
    ) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/").permitAll()
                .anyRequest().authenticated()
            )
            .oauth2Login(Customizer.withDefaults())
            .logout(logout -> logout
                .logoutSuccessHandler(oidcLogoutSuccessHandler(clientRegistrationRepository))
            );
        return http.build();
    }

    private LogoutSuccessHandler oidcLogoutSuccessHandler(
            ClientRegistrationRepository clientRegistrationRepository
    ) {
        OidcClientInitiatedLogoutSuccessHandler handler =
                new OidcClientInitiatedLogoutSuccessHandler(clientRegistrationRepository);
        // Must match a Post-Logout Redirect URI registered on the Warden client.
        handler.setPostLogoutRedirectUri("{baseUrl}");
        return handler;
    }
}
```

---

## Part 2: Spring Boot OAuth2 Resource Server

### 2.1 Dependency

```kotlin
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-web")
}
```

### 2.2 `application.yaml`

```yaml
warden:
  issuer-uri: http://localhost:8080/realms/acme
  audience: https://api.example.com

spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: ${warden.issuer-uri}
```

### 2.3 Signing Algorithm Note (`RS256`, `ES256`, `EdDSA`)

Warden can sign realm tokens with `RS256`, `ES256` (`P-256`), or `EdDSA` (`Ed25519`):

- **`RS256` and `ES256`** work out of the box with Spring Security's default `NimbusJwtDecoder`.
- **`EdDSA` (`Ed25519`)** is **not** handled by Nimbus JOSE+JWT's default `JWSVerificationKeySelector` without an extra crypto provider (such as Google Tink) or a custom JCA `Ed25519` verifier (Java 15+ includes standard `Signature.getInstance("Ed25519")` in JCA — this is how Warden's own `WardenJwtDecoder` and `AdminApiJwtDecoder` verify `EdDSA`). If your realm uses `EdDSA` keys, either configure a realm `RS256`/`ES256` signing key or add Google Tink / a custom JCA `Ed25519` decoder.

### 2.4 Audience Validation & Warden Claim Converter

Warden emits these claims on user Access Tokens:

- `roles`: effective realm roles (direct + group-inherited). Always present.
- `permissions`: effective permissions. Present **only when the user has at least 1 effective permission** (never added to ID Tokens by default).
- `groups`: group names. Present when the `groups` scope is granted or the client enables **Include groups claim**.
- `org_id`, `org_name`, `org_roles`: present when an organization authorization context is granted (`org_roles` is emitted for user tokens; omitted on `client_credentials`).
- `scope`: space-delimited OAuth2 scopes.
- `aud`: populated from RFC 8707 `resource` parameter grants (for example, `https://api.example.com`).

```java
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
public class ResourceServerSecurityConfig {

    @Bean
    SecurityFilterChain apiSecurityFilterChain(HttpSecurity http) throws Exception {
        http
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/admin/**").hasRole("admin")
                .anyRequest().authenticated()
            )
            .oauth2ResourceServer(oauth2 -> oauth2
                .jwt(jwt -> jwt.jwtAuthenticationConverter(wardenJwtAuthenticationConverter()))
            );
        return http.build();
    }

    @Bean
    JwtDecoder jwtDecoder(
            @Value("${warden.issuer-uri}") String issuerUri,
            @Value("${warden.audience}") String expectedAudience
    ) {
        NimbusJwtDecoder decoder = JwtDecoders.fromIssuerLocation(issuerUri);

        OAuth2TokenValidator<Jwt> withIssuer = JwtValidators.createDefaultWithIssuer(issuerUri);
        OAuth2TokenValidator<Jwt> withAudience = jwt -> {
            List<String> audiences = jwt.getAudience();
            if (audiences != null && audiences.contains(expectedAudience)) {
                return OAuth2TokenValidatorResult.success();
            }
            return OAuth2TokenValidatorResult.failure(
                new OAuth2Error("invalid_token", "Required audience is missing", null)
            );
        };

        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(withIssuer, withAudience));
        return decoder;
    }

    @Bean
    JwtAuthenticationConverter wardenJwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter scopeConverter = new JwtGrantedAuthoritiesConverter();
        // Produces SCOPE_<scope> authorities from the `scope` claim.

        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Collection<GrantedAuthority> authorities = new ArrayList<>(scopeConverter.convert(jwt));
            addAuthorities(authorities, jwt.getClaimAsStringList("roles"), "ROLE_");
            addAuthorities(authorities, jwt.getClaimAsStringList("permissions"), "PERM_");
            addAuthorities(authorities, jwt.getClaimAsStringList("org_roles"), "ORG_ROLE_");
            return authorities;
        });
        return converter;
    }

    private static void addAuthorities(
            Collection<GrantedAuthority> target,
            List<String> values,
            String prefix
    ) {
        if (values == null) return;
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                target.add(new SimpleGrantedAuthority(prefix + value));
            }
        }
    }
}
```

You can now enforce Warden claims with standard Spring Security expressions:

```java
@PreAuthorize("hasRole('admin')")
@GetMapping("/api/admin/summary")
public String adminSummary() { ... }

@PreAuthorize("hasAuthority('PERM_orders:write')")
@PostMapping("/api/orders")
public void createOrder() { ... }

@PreAuthorize("hasAuthority('ORG_ROLE_owner')")
@DeleteMapping("/api/org/billing")
public void deleteBilling() { ... }
```
