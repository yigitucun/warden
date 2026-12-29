package com.yigitucun.warden.jwk.infrastructure;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.yigitucun.warden.jwk.application.Ed25519JcaSupport;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.util.Assert;

/**
 * Realm-aware {@link JwtEncoder} supporting {@code RS256}, {@code ES256}, and {@code EdDSA} (Ed25519).
 *
 * <p>Delegates {@code RS256} and {@code ES256} signing to {@link NimbusJwtEncoder} and signs
 * {@code EdDSA} JWTs using Java 25's standard JCA Ed25519 provider (avoiding optional Tink dependencies).
 */
public class WardenJwtEncoder implements JwtEncoder {

	private final JwkKeyService jwkKeyService;
	private final NimbusJwtEncoder nimbusJwtEncoder;

	public WardenJwtEncoder(JWKSource<SecurityContext> jwkSource, JwkKeyService jwkKeyService) {
		Assert.notNull(jwkSource, "jwkSource cannot be null");
		Assert.notNull(jwkKeyService, "jwkKeyService cannot be null");
		this.jwkKeyService = jwkKeyService;
		this.nimbusJwtEncoder = new NimbusJwtEncoder(jwkSource);
	}

	@Override
	public Jwt encode(JwtEncoderParameters parameters) throws JwtEncodingException {
		Assert.notNull(parameters, "parameters cannot be null");
		Optional<Realm> realmOpt = RealmContext.currentOptional();
		if (realmOpt.isEmpty()) {
			return this.nimbusJwtEncoder.encode(parameters);
		}

		JWK activeKey = this.jwkKeyService.getActiveSigningJwk(realmOpt.get().id());
		JwsHeader incomingHeader = parameters.getJwsHeader();
		JwtClaimsSet claims = parameters.getClaims();

		if (activeKey instanceof OctetKeyPair okp) {
			return encodeEdDsa(incomingHeader, claims, okp);
		}
		if (activeKey instanceof ECKey) {
			JwsHeader effectiveHeader = copyHeaderWithAlgorithm(incomingHeader, SignatureAlgorithm.ES256);
			return this.nimbusJwtEncoder.encode(JwtEncoderParameters.from(effectiveHeader, claims));
		}
		if (activeKey instanceof RSAKey) {
			JwsHeader effectiveHeader = copyHeaderWithAlgorithm(incomingHeader, SignatureAlgorithm.RS256);
			return this.nimbusJwtEncoder.encode(JwtEncoderParameters.from(effectiveHeader, claims));
		}
		throw new JwtEncodingException("Unsupported active signing JWK type: " + activeKey.getKeyType());
	}

	private static JwsHeader copyHeaderWithAlgorithm(
			JwsHeader source,
			SignatureAlgorithm algorithm
	) {
		JwsHeader.Builder builder = JwsHeader.with(algorithm);
		if (source != null) {
			source.getHeaders().forEach((name, value) -> {
				if (!"alg".equals(name) && !"kid".equals(name)) {
					builder.header(name, value);
				}
			});
		}
		return builder.build();
	}

	private static Jwt encodeEdDsa(JwsHeader incomingHeader, JwtClaimsSet claims, OctetKeyPair okp) {
		JWSHeader.Builder headerBuilder = new JWSHeader.Builder(JWSAlgorithm.EdDSA)
				.keyID(okp.getKeyID());
		if (incomingHeader != null && incomingHeader.getType() != null) {
			headerBuilder.type(new JOSEObjectType(incomingHeader.getType()));
		}
		else {
			headerBuilder.type(JOSEObjectType.JWT);
		}
		JWSHeader jwsHeader = headerBuilder.build();
		JWTClaimsSet nimbusClaims = toNimbusClaimsSet(claims);

		Base64URL encodedHeader = jwsHeader.toBase64URL();
		Base64URL encodedPayload = Base64URL.encode(nimbusClaims.toString().getBytes(StandardCharsets.UTF_8));
		byte[] signingInput = (encodedHeader.toString() + "." + encodedPayload.toString())
				.getBytes(StandardCharsets.US_ASCII);
		byte[] signatureBytes = Ed25519JcaSupport.sign(okp, signingInput);
		String compactJws = encodedHeader + "." + encodedPayload + "." + Base64URL.encode(signatureBytes);

		Map<String, Object> headersMap = new LinkedHashMap<>();
		if (incomingHeader != null) {
			headersMap.putAll(incomingHeader.getHeaders());
		}
		headersMap.put("alg", JWSAlgorithm.EdDSA.getName());
		headersMap.put("kid", okp.getKeyID());
		headersMap.putIfAbsent("typ", JOSEObjectType.JWT.toString());

		return new Jwt(compactJws, claims.getIssuedAt(), claims.getExpiresAt(), headersMap, claims.getClaims());
	}

	@SuppressWarnings("unchecked")
	private static JWTClaimsSet toNimbusClaimsSet(JwtClaimsSet claims) {
		JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
		claims.getClaims().forEach((name, value) -> {
			if (value instanceof Instant instant) {
				if ("exp".equals(name) || "nbf".equals(name) || "iat".equals(name)) {
					builder.claim(name, Date.from(instant));
				}
				else {
					builder.claim(name, instant.getEpochSecond());
				}
			}
			else if ("iss".equals(name) && value instanceof URL url) {
				builder.issuer(url.toString());
			}
			else if ("aud".equals(name) && value instanceof List<?> list) {
				builder.audience((List<String>) list);
			}
			else {
				builder.claim(name, value);
			}
		});
		return builder.build();
	}

}
