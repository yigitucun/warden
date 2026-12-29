package com.yigitucun.warden.oauth2.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * Generates OpenID Connect Back-Channel Logout 1.0 compliant {@code logout_token} JWTs.
 *
 * <p>Signs fresh tokens at dispatch time using the realm's active signing key
 * ({@code RS256}, {@code ES256}, or {@code EdDSA}) via {@link JwtEncoder} with explicit
 * JOSE header {@code typ="logout+jwt"} and strictly excludes forbidden ID token claims
 * ({@code nonce}, {@code at_hash}, {@code c_hash}, {@code auth_time}).
 */
@Service
public class BackChannelLogoutTokenService {

	public static final String LOGOUT_TOKEN_TYPE = "logout+jwt";
	public static final String BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

	private final JwtEncoder jwtEncoder;
	private final BackChannelLogoutProperties properties;
	private final Clock clock;

	@Autowired
	public BackChannelLogoutTokenService(JwtEncoder jwtEncoder, BackChannelLogoutProperties properties) {
		this(jwtEncoder, properties, Clock.systemUTC());
	}

	BackChannelLogoutTokenService(JwtEncoder jwtEncoder, BackChannelLogoutProperties properties, Clock clock) {
		this.jwtEncoder = Objects.requireNonNull(jwtEncoder, "jwtEncoder must not be null");
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public SignedLogoutToken createLogoutToken(
			Realm realm,
			String issuer,
			String clientId,
			String subject,
			@Nullable String oidcSid
	) {
		Objects.requireNonNull(realm, "realm must not be null");
		if (!StringUtils.hasText(issuer)) {
			throw new IllegalArgumentException("issuer must not be blank");
		}
		if (!StringUtils.hasText(clientId)) {
			throw new IllegalArgumentException("clientId must not be blank");
		}
		if (!StringUtils.hasText(subject) && !StringUtils.hasText(oidcSid)) {
			throw new IllegalArgumentException("At least one of subject or oidcSid must be present");
		}

		Instant iat = Instant.now(this.clock).truncatedTo(ChronoUnit.SECONDS);
		Instant exp = iat.plusSeconds(this.properties.getTokenTtlSeconds());
		String jti = UUID.randomUUID().toString();

		// WardenJwtEncoder automatically selects the realm's active key algorithm (RS256, ES256, or EdDSA)
		// and matching kid while preserving the explicit typ="logout+jwt" header.
		JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
				.type(LOGOUT_TOKEN_TYPE)
				.build();

		JwtClaimsSet.Builder claimsBuilder = JwtClaimsSet.builder()
				.issuer(issuer)
				.audience(List.of(clientId))
				.issuedAt(iat)
				.expiresAt(exp)
				.id(jti)
				.claim("events", Map.of(BACKCHANNEL_LOGOUT_EVENT, Map.of()));

		if (StringUtils.hasText(subject)) {
			claimsBuilder.subject(subject);
		}
		if (StringUtils.hasText(oidcSid)) {
			claimsBuilder.claim("sid", oidcSid);
		}

		JwtClaimsSet claims = claimsBuilder.build();
		Jwt jwt = RealmContext.callWith(realm, () -> this.jwtEncoder.encode(JwtEncoderParameters.from(header, claims)));
		return new SignedLogoutToken(jwt.getTokenValue(), jti);
	}

	public record SignedLogoutToken(String tokenValue, String jti) {

		@Override
		public String toString() {
			return "SignedLogoutToken[jti=" + this.jti + ", tokenValue=[REDACTED]]";
		}

	}

}
