package com.yigitucun.warden.jwk.infrastructure;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.yigitucun.warden.jwk.application.Ed25519JcaSupport;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.util.Assert;

/**
 * {@link JwtDecoder} strictly pinned to {@code RS256}, {@code ES256} ({@code P-256}),
 * and {@code EdDSA} ({@code Ed25519}).
 *
 * <p>Verifies header {@code alg} against the matched JWK's {@code alg}, {@code kty}, and
 * {@code crv} before accepting any signature, delegating {@code RS256}/{@code ES256} verification
 * to Nimbus and {@code EdDSA} verification to Java 25's standard JCA Ed25519 provider.
 */
public class WardenJwtDecoder implements JwtDecoder {

	public static final Set<JWSAlgorithm> SUPPORTED_ALGORITHMS = Set.of(
			JWSAlgorithm.RS256,
			JWSAlgorithm.ES256,
			JWSAlgorithm.EdDSA
	);
	public static final Set<JWSAlgorithm> NIMBUS_SUPPORTED_ALGORITHMS = Set.of(
			JWSAlgorithm.RS256,
			JWSAlgorithm.ES256
	);

	private static final OAuth2TokenValidator<Jwt> DEFAULT_TIMESTAMP_VALIDATOR = new JwtTimestampValidator();

	private final JWKSource<SecurityContext> jwkSource;
	private final JwtDecoder delegate;

	public WardenJwtDecoder(JWKSource<SecurityContext> jwkSource) {
		Assert.notNull(jwkSource, "jwkSource cannot be null");
		this.jwkSource = jwkSource;
		this.delegate = createPinnedNimbusDecoder(jwkSource);
	}

	@Override
	public Jwt decode(String token) throws JwtException {
		SignedJWT signedJwt = parseSignedJwt(token);
		JWSAlgorithm algorithm = signedJwt.getHeader().getAlgorithm();
		if (!SUPPORTED_ALGORITHMS.contains(algorithm)) {
			throw new BadJwtException("Unsupported JWT signing algorithm");
		}
		if (JWSAlgorithm.EdDSA.equals(algorithm)) {
			return decodeEdDsa(signedJwt, this.jwkSource, DEFAULT_TIMESTAMP_VALIDATOR);
		}
		assertJwkPinning(signedJwt, this.jwkSource);
		return this.delegate.decode(token);
	}

	public static NimbusJwtDecoder createPinnedNimbusDecoder(JWKSource<SecurityContext> jwkSource) {
		ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
		jwtProcessor.setJWSKeySelector(
				new JWSVerificationKeySelector<>(NIMBUS_SUPPORTED_ALGORITHMS, jwkSource));
		// NimbusJwtDecoder handles timestamp/claims validation itself.
		jwtProcessor.setJWTClaimsSetVerifier((claims, context) -> {
		});
		return new NimbusJwtDecoder(jwtProcessor);
	}

	public static void assertJwkPinning(SignedJWT signedJwt, JWKSource<SecurityContext> jwkSource) {
		JWSAlgorithm algorithm = signedJwt.getHeader().getAlgorithm();
		if (!SUPPORTED_ALGORITHMS.contains(algorithm)) {
			throw new BadJwtException("Unsupported JWT signing algorithm");
		}
		String kid = signedJwt.getHeader().getKeyID();
		JWKMatcher.Builder matcherBuilder = new JWKMatcher.Builder()
				.keyUses(KeyUse.SIGNATURE, null);
		if (kid != null && !kid.isBlank()) {
			matcherBuilder.keyID(kid);
		}
		List<JWK> candidates;
		try {
			candidates = jwkSource.get(new JWKSelector(matcherBuilder.build()), null);
		}
		catch (KeySourceException ex) {
			throw new BadJwtException("Failed to load verification keys", ex);
		}
		if (candidates.isEmpty()) {
			throw new BadJwtException("No matching verification key found");
		}
		boolean anyPinnedMatch = candidates.stream().anyMatch(jwk -> matchesPinnedAlgorithm(algorithm, jwk));
		if (!anyPinnedMatch) {
			throw new BadJwtException("JWT signing algorithm does not match verification key");
		}
	}

	public static boolean matchesPinnedAlgorithm(JWSAlgorithm headerAlg, JWK jwk) {
		if (headerAlg == null || jwk == null || !SUPPORTED_ALGORITHMS.contains(headerAlg)) {
			return false;
		}
		if (jwk.getAlgorithm() != null && !headerAlg.getName().equals(jwk.getAlgorithm().getName())) {
			return false;
		}
		if (JWSAlgorithm.RS256.equals(headerAlg)) {
			return jwk instanceof RSAKey && KeyType.RSA.equals(jwk.getKeyType());
		}
		if (JWSAlgorithm.ES256.equals(headerAlg)) {
			return jwk instanceof ECKey ecKey
					&& KeyType.EC.equals(ecKey.getKeyType())
					&& Curve.P_256.equals(ecKey.getCurve());
		}
		if (JWSAlgorithm.EdDSA.equals(headerAlg)) {
			return jwk instanceof OctetKeyPair okp
					&& KeyType.OKP.equals(okp.getKeyType())
					&& Curve.Ed25519.equals(okp.getCurve());
		}
		return false;
	}

	public static Jwt decodeEdDsa(
			SignedJWT signedJwt,
			JWKSource<SecurityContext> jwkSource,
			OAuth2TokenValidator<Jwt> validator
	) {
		if (!JWSAlgorithm.EdDSA.equals(signedJwt.getHeader().getAlgorithm())) {
			throw new BadJwtException("Expected EdDSA JWT signing algorithm");
		}
		String kid = signedJwt.getHeader().getKeyID();
		JWKMatcher.Builder matcherBuilder = new JWKMatcher.Builder()
				.keyType(KeyType.OKP)
				.curves(Curve.Ed25519)
				.algorithms(JWSAlgorithm.EdDSA, null)
				.keyUses(KeyUse.SIGNATURE, null);
		if (kid != null && !kid.isBlank()) {
			matcherBuilder.keyID(kid);
		}
		List<JWK> candidates;
		try {
			candidates = jwkSource.get(new JWKSelector(matcherBuilder.build()), null);
		}
		catch (KeySourceException ex) {
			throw new BadJwtException("Failed to load Ed25519 verification keys", ex);
		}
		if (candidates.isEmpty()) {
			throw new BadJwtException("No matching Ed25519 verification key found");
		}

		byte[] signingInput = signedJwt.getSigningInput();
		byte[] signatureBytes = signedJwt.getSignature().decode();
		boolean verified = false;
		for (JWK candidate : candidates) {
			if (matchesPinnedAlgorithm(JWSAlgorithm.EdDSA, candidate)
					&& candidate instanceof OctetKeyPair okp
					&& Ed25519JcaSupport.verify(okp, signingInput, signatureBytes)) {
				verified = true;
				break;
			}
		}
		if (!verified) {
			throw new BadJwtException("Invalid EdDSA JWT signature");
		}

		JWTClaimsSet nimbusClaims;
		try {
			nimbusClaims = signedJwt.getJWTClaimsSet();
		}
		catch (ParseException ex) {
			throw new BadJwtException("Invalid JWT claims set", ex);
		}

		Map<String, Object> headers = new LinkedHashMap<>(signedJwt.getHeader().toJSONObject());
		Map<String, Object> claims = new LinkedHashMap<>(nimbusClaims.getClaims());
		if (claims.get("iat") instanceof Date iat) {
			claims.put("iat", iat.toInstant());
		}
		if (claims.get("exp") instanceof Date exp) {
			claims.put("exp", exp.toInstant());
		}
		if (claims.get("nbf") instanceof Date nbf) {
			claims.put("nbf", nbf.toInstant());
		}

		Jwt jwt = new Jwt(
				signedJwt.serialize(),
				nimbusClaims.getIssueTime() != null ? nimbusClaims.getIssueTime().toInstant() : null,
				nimbusClaims.getExpirationTime() != null ? nimbusClaims.getExpirationTime().toInstant() : null,
				headers,
				claims
		);
		OAuth2TokenValidatorResult result = validator.validate(jwt);
		if (result.hasErrors()) {
			throw new JwtValidationException("JWT validation failed", result.getErrors());
		}
		return jwt;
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

	public static byte[] asciiBytes(String value) {
		return value.getBytes(StandardCharsets.US_ASCII);
	}

}
