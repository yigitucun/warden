package com.yigitucun.warden.api.security;

import java.text.ParseException;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.infrastructure.WardenJwtDecoder;
import com.yigitucun.warden.oauth2.infrastructure.AuthorizationServerConfiguration;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Multi-realm local {@link JwtDecoder} for the Admin REST API.
 *
 * <p>Validates signatures strictly against Warden's own Caffeine/PG-notify backed public JWK set
 * ({@link JwkKeyService}) for the realm identified in the {@code iss} claim, without ever making
 * outbound network calls. Caches a {@link NimbusJwtDecoder} per realm/issuer keyed against the
 * active {@link JWKSet} reference so key rotations immediately refresh the decoder.
 */
public class AdminApiJwtDecoder implements JwtDecoder {

	private static final Set<JWSAlgorithm> SUPPORTED_ALGORITHMS = Set.of(
			JWSAlgorithm.RS256,
			JWSAlgorithm.ES256,
			JWSAlgorithm.EdDSA
	);
	private static final Set<JWSAlgorithm> NIMBUS_SUPPORTED_ALGORITHMS = Set.of(
			JWSAlgorithm.RS256,
			JWSAlgorithm.ES256
	);

	private static final long DECODER_CACHE_MAX_SIZE = 2_000;
	private static final Duration DECODER_CACHE_TTL = Duration.ofMinutes(10);

	private final RealmService realmService;
	private final JwkKeyService jwkKeyService;
	private final OAuth2ClientService clientService;
	private final Cache<DecoderCacheKey, CachedDecoder> decoderCache = Caffeine.newBuilder()
			.maximumSize(DECODER_CACHE_MAX_SIZE)
			.expireAfterAccess(DECODER_CACHE_TTL)
			.build();

	public AdminApiJwtDecoder(
			RealmService realmService,
			JwkKeyService jwkKeyService,
			OAuth2ClientService clientService
	) {
		this.realmService = realmService;
		this.jwkKeyService = jwkKeyService;
		this.clientService = clientService;
	}

	@Override
	public Jwt decode(String token) throws JwtException {
		SignedJWT signedJwt = parseSignedJwt(token);
		JWSAlgorithm algorithm = signedJwt.getHeader().getAlgorithm();
		if (!SUPPORTED_ALGORITHMS.contains(algorithm)) {
			throw new BadJwtException("Unsupported JWT signing algorithm");
		}

		String issuer = extractIssuer(signedJwt);
		String realmSlug = AdminApiIssuerParser.extractRealmSlug(issuer)
				.orElseThrow(() -> new BadJwtException("Invalid or untrusted JWT issuer"));

		Realm realm = this.realmService.findByName(realmSlug)
				.filter(Realm::enabled)
				.orElseThrow(() -> new BadJwtException("JWT issuer realm is unknown or disabled"));

		JWKSet publicJwkSet = this.jwkKeyService.getPublicJwkSet(realm.id());
		if (publicJwkSet.getKeys().isEmpty()) {
			throw new BadJwtException("No active verification keys available for realm");
		}

		Jwt verified;
		if (JWSAlgorithm.EdDSA.equals(algorithm)) {
			OAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(
					new JwtTimestampValidator(),
					new JwtIssuerValidator(issuer)
			);
			verified = WardenJwtDecoder.decodeEdDsa(signedJwt, new ImmutableJWKSet<>(publicJwkSet), validator);
		}
		else {
			WardenJwtDecoder.assertJwkPinning(signedJwt, new ImmutableJWKSet<>(publicJwkSet));
			NimbusJwtDecoder decoder = getOrCreateDecoder(realm.id(), issuer, publicJwkSet);
			verified = decoder.decode(token);
		}
		validateServiceAccountToken(realm, verified);
		return verified;
	}

	private NimbusJwtDecoder getOrCreateDecoder(UUID realmId, String expectedIssuer, JWKSet publicJwkSet) {
		DecoderCacheKey key = new DecoderCacheKey(realmId, expectedIssuer);
		CachedDecoder cached = this.decoderCache.getIfPresent(key);
		if (cached != null && cached.jwkSet() == publicJwkSet) {
			return cached.decoder();
		}
		NimbusJwtDecoder created = buildDecoder(expectedIssuer, publicJwkSet);
		this.decoderCache.put(key, new CachedDecoder(publicJwkSet, created));
		return created;
	}

	private static NimbusJwtDecoder buildDecoder(String expectedIssuer, JWKSet publicJwkSet) {
		DefaultJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
		jwtProcessor.setJWSKeySelector(
				new JWSVerificationKeySelector<>(NIMBUS_SUPPORTED_ALGORITHMS, new ImmutableJWKSet<>(publicJwkSet)));

		NimbusJwtDecoder decoder = new NimbusJwtDecoder(jwtProcessor);
		OAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(
				new JwtTimestampValidator(),
				new JwtIssuerValidator(expectedIssuer)
		);
		decoder.setJwtValidator(validator);
		return decoder;
	}

	private static SignedJWT parseSignedJwt(String token) {
		if (token == null || token.isBlank()) {
			throw new BadJwtException("Missing JWT token");
		}
		try {
			JWT parsed = JWTParser.parse(token);
			if (!(parsed instanceof SignedJWT signedJwt)) {
				throw new BadJwtException("JWT must be signed");
			}
			return signedJwt;
		}
		catch (ParseException ex) {
			throw new BadJwtException("Malformed JWT token", ex);
		}
	}

	private static String extractIssuer(SignedJWT signedJwt) {
		try {
			String issuer = signedJwt.getJWTClaimsSet().getIssuer();
			if (issuer == null || issuer.isBlank()) {
				throw new BadJwtException("JWT issuer claim is missing");
			}
			return issuer;
		}
		catch (ParseException ex) {
			throw new BadJwtException("Invalid JWT claims set", ex);
		}
	}

	private void validateServiceAccountToken(Realm realm, Jwt jwt) {
		List<String> audience = jwt.getAudience();
		if (audience == null || audience.size() != 1 || !AdminApiScopes.ADMIN_API_AUDIENCE.equals(audience.getFirst())) {
			throw new BadJwtException("JWT audience is not authorized for the Warden Admin API");
		}
		String grantType = jwt.getClaimAsString(AuthorizationServerConfiguration.GRANT_TYPE_CLAIM);
		if (!OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS.equals(grantType)) {
			throw new BadJwtException("Admin API requires a client_credentials service-account token");
		}
		String clientId = jwt.getClaimAsString(AuthorizationServerConfiguration.CLIENT_ID_CLAIM);
		String subject = jwt.getSubject();
		if (clientId == null || clientId.isBlank() || !clientId.equals(subject)) {
			throw new BadJwtException("JWT client identity claim is missing or inconsistent");
		}
		OAuth2Client client = this.clientService.findByClientId(realm.id(), clientId)
				.filter(OAuth2Client::enabled)
				.orElseThrow(() -> new BadJwtException("Service-account client is unknown or disabled"));
		if (!client.grantTypes().contains(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)) {
			throw new BadJwtException("Client is not authorized for client_credentials grant");
		}
	}

	private record DecoderCacheKey(UUID realmId, String expectedIssuer) {
	}

	private record CachedDecoder(JWKSet jwkSet, NimbusJwtDecoder decoder) {
	}

}
