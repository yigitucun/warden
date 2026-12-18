package com.yigitucun.warden.jwk.infrastructure;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import org.springframework.stereotype.Component;

@Component
public class RealmAwareJwkSource implements JWKSource<SecurityContext> {

	private final JwkKeyService jwkKeyService;

	public RealmAwareJwkSource(JwkKeyService jwkKeyService) {
		this.jwkKeyService = jwkKeyService;
	}

	@Override
	public List<JWK> get(JWKSelector jwkSelector, SecurityContext context) throws KeySourceException {
		Objects.requireNonNull(jwkSelector, "jwkSelector must not be null");
		UUID realmId = RealmContext.current().id();

		if (isSigningKeyRequest(jwkSelector.getMatcher())) {
			RSAKey activeSigningKey = jwkKeyService.getActiveSigningJwk(realmId);
			return jwkSelector.select(new JWKSet(activeSigningKey));
		}

		JWKSet publicJwkSet = jwkKeyService.getPublicJwkSet(realmId);
		if (publicJwkSet.getKeys().isEmpty()) {
			jwkKeyService.getOrCreateActiveKey(realmId);
			publicJwkSet = jwkKeyService.getPublicJwkSet(realmId);
		}
		return jwkSelector.select(publicJwkSet);
	}

	private static boolean isSigningKeyRequest(JWKMatcher matcher) {
		if (matcher == null) {
			return false;
		}
		if (matcher.isPrivateOnly()) {
			return true;
		}
		return !matcher.isPublicOnly()
				&& matcher.getKeyIDs() == null
				&& matcher.getKeyTypes() != null
				&& matcher.getKeyUses() != null
				&& matcher.getKeyUses().contains(KeyUse.SIGNATURE);
	}

}
