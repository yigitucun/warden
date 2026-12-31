package com.yigitucun.warden.scim.infrastructure;

import java.util.List;

import com.yigitucun.warden.scim.domain.ScimPrincipal;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * Stateless Spring Security authentication token for an authenticated SCIM 2.0 bearer token.
 */
public final class ScimAuthenticationToken extends AbstractAuthenticationToken {

	public static final String AUTHORITY_SCIM = "ROLE_SCIM";

	private final ScimPrincipal principal;

	public ScimAuthenticationToken(ScimPrincipal principal) {
		super(List.of(new SimpleGrantedAuthority(AUTHORITY_SCIM)));
		this.principal = principal;
		setAuthenticated(true);
	}

	@Override
	public Object getCredentials() {
		return "";
	}

	@Override
	public ScimPrincipal getPrincipal() {
		return this.principal;
	}

	@Override
	public String getName() {
		return this.principal.actorLabel();
	}

}
