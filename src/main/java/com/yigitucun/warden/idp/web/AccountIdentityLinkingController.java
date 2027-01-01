package com.yigitucun.warden.idp.web;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.application.IdpPrincipalResolver;
import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Initiates CSRF-protected, session-bound federated identity linking flows from the Account Portal.
 * The callback itself is handled by {@code BrokerLoginController} using the existing registered
 * broker callback URI, strictly verifying that {@code intent == LINK} and the authenticated session
 * matches the initiating {@code user_id} and {@code realm_id}.
 */
@Controller
@RequestMapping("/realms/{realm}/account/identities")
public class AccountIdentityLinkingController {

	private static final int TOKEN_BYTE_LENGTH = 32;

	private final IdentityProviderService identityProviderService;
	private final FederatedIdentityService federatedIdentityService;
	private final IdpPrincipalResolver principalResolver;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public AccountIdentityLinkingController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			IdpPrincipalResolver principalResolver
	) {
		this(identityProviderService, federatedIdentityService, principalResolver, new SecureRandom(), Clock.systemUTC());
	}

	AccountIdentityLinkingController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			IdpPrincipalResolver principalResolver,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.identityProviderService = identityProviderService;
		this.federatedIdentityService = federatedIdentityService;
		this.principalResolver = principalResolver;
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	@PostMapping("/{providerId}/link")
	public void initiateLink(
			@PathVariable("providerId") UUID providerId,
			Authentication authentication,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		Realm realm = RealmContext.current();
		IdpPrincipalResolver.AuthenticatedPrincipal principal = requirePrincipalInRealm(authentication, realm);
		if (!realm.allowSelfServiceAccountLinking()) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Self-service account linking is disabled for this realm");
		}

		IdentityProvider provider = this.identityProviderService.findById(realm.id(), providerId)
				.filter(IdentityProvider::enabled)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity provider not available"));

		if (this.federatedIdentityService.findByUserAndProvider(realm.id(), principal.userId(), provider.id()).isPresent()) {
			throw new ResponseStatusException(HttpStatus.CONFLICT, "This identity provider is already linked to your account");
		}

		String state = generateRandomToken();
		String nonce = provider.isOidc() ? generateRandomToken() : null;
		String codeVerifier = provider.preset().isPkceEnabled() ? generateRandomToken() : null;
		String codeChallenge = codeVerifier != null ? BrokerAuthorizationRequest.computeS256CodeChallenge(codeVerifier) : null;
		String callbackUri = ServletUriComponentsBuilder.fromCurrentContextPath()
				.path("/realms/{realm}/broker/{alias}/callback")
				.buildAndExpand(realm.name(), provider.alias())
				.toUriString();

		BrokerAuthorizationRequest linkRequest = BrokerAuthorizationRequest.forLink(
				realm.id(),
				provider.id(),
				provider.alias(),
				state,
				nonce,
				codeVerifier,
				callbackUri,
				Instant.now(this.clock),
				principal.userId()
		);
		HttpSession session = request.getSession(true);
		session.setAttribute(BrokerAuthorizationRequest.SESSION_ATTRIBUTE, linkRequest);

		UriComponentsBuilder uriBuilder = UriComponentsBuilder
				.fromUriString(provider.effectiveAuthorizationUri())
				.queryParam("response_type", "code")
				.queryParam("client_id", provider.clientId())
				.queryParam("redirect_uri", callbackUri)
				.queryParam("scope", provider.scopes())
				.queryParam("state", state);
		if (nonce != null) {
			uriBuilder.queryParam("nonce", nonce);
		}
		if (codeChallenge != null) {
			uriBuilder.queryParam("code_challenge", codeChallenge);
			uriBuilder.queryParam("code_challenge_method", "S256");
		}

		response.sendRedirect(uriBuilder.encode().build().toUriString());
	}

	private String generateRandomToken() {
		byte[] bytes = new byte[TOKEN_BYTE_LENGTH];
		this.secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private IdpPrincipalResolver.AuthenticatedPrincipal requirePrincipalInRealm(Authentication authentication, Realm realm) {
		IdpPrincipalResolver.AuthenticatedPrincipal principal = this.principalResolver.resolve(authentication)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN, "Authentication required"));
		if (!realm.id().equals(principal.realmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm account access denied");
		}
		return principal;
	}

}
