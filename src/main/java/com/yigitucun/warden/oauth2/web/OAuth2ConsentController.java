package com.yigitucun.warden.oauth2.web;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.yigitucun.warden.oauth2.infrastructure.ResourceIndicatorSupport;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.web.WardenLocalizer;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
public class OAuth2ConsentController {

	private static final Set<String> KNOWN_SCOPES = Set.of(
			OidcScopes.PROFILE,
			OidcScopes.EMAIL,
			"groups",
			OidcScopes.ADDRESS,
			OidcScopes.PHONE,
			"offline_access"
	);

	private static final OAuth2TokenType STATE_TOKEN_TYPE = new OAuth2TokenType(OAuth2ParameterNames.STATE);

	private final RegisteredClientRepository registeredClientRepository;
	private final OAuth2AuthorizationService authorizationService;
	private final OAuth2AuthorizationConsentService authorizationConsentService;
	private final ResourceServerService resourceServerService;
	private final WardenLocalizer localizer;

	public OAuth2ConsentController(
			RegisteredClientRepository registeredClientRepository,
			OAuth2AuthorizationService authorizationService,
			OAuth2AuthorizationConsentService authorizationConsentService,
			ResourceServerService resourceServerService,
			WardenLocalizer localizer
	) {
		this.registeredClientRepository = registeredClientRepository;
		this.authorizationService = authorizationService;
		this.authorizationConsentService = authorizationConsentService;
		this.resourceServerService = resourceServerService;
		this.localizer = localizer;
	}

	@GetMapping("/realms/{realm}/oauth2/consent")
	public String consent(
			@RequestParam(name = OAuth2ParameterNames.CLIENT_ID, defaultValue = "") String clientId,
			@RequestParam(name = OAuth2ParameterNames.SCOPE, defaultValue = "") String scope,
			@RequestParam(name = OAuth2ParameterNames.STATE, defaultValue = "") String state,
			@RequestParam(name = OAuth2ParameterNames.USER_CODE, required = false) String userCode,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);

		if (!StringUtils.hasText(clientId) || !StringUtils.hasText(state)) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing required consent parameters");
		}

		RegisteredClient registeredClient = this.registeredClientRepository.findByClientId(clientId.trim());
		if (registeredClient == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown or unauthorized client for realm");
		}

		Set<String> allowedScopes = new LinkedHashSet<>(registeredClient.getScopes());
		Map<String, String> apiScopeDescriptions = Map.of();
		OAuth2Authorization pendingAuthorization = this.authorizationService.findByToken(state, STATE_TOKEN_TYPE);
		if (pendingAuthorization != null
				&& registeredClient.getId().equals(pendingAuthorization.getRegisteredClientId())
				&& principal.getUsername().equals(pendingAuthorization.getPrincipalName())) {
			OAuth2AuthorizationRequest pendingRequest =
					pendingAuthorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
			if (pendingRequest != null) {
				allowedScopes.addAll(pendingRequest.getScopes());
				List<String> requestedResources =
						ResourceIndicatorSupport.extractResources(pendingRequest.getAdditionalParameters());
				if (!requestedResources.isEmpty()) {
					apiScopeDescriptions =
							this.resourceServerService.findScopeDescriptionsForResources(realm.id(), requestedResources);
				}
			}
		}

		Set<String> requestedScopes = new LinkedHashSet<>();
		for (String requested : StringUtils.delimitedListToStringArray(scope, " ")) {
			if (!StringUtils.hasText(requested)) {
				continue;
			}
			if (!allowedScopes.contains(requested)) {
				throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Requested scope is not allowed for client");
			}
			requestedScopes.add(requested);
		}

		OAuth2AuthorizationConsent existingConsent = this.authorizationConsentService.findById(
				registeredClient.getId(),
				principal.getUsername()
		);
		Set<String> authorizedScopes = existingConsent != null
				? existingConsent.getScopes()
				: Collections.emptySet();

		List<ConsentScopeOption> scopesToApprove = new ArrayList<>();
		List<ConsentScopeOption> previouslyApprovedScopes = new ArrayList<>();

		for (String requested : requestedScopes) {
			if (OidcScopes.OPENID.equals(requested)) {
				continue;
			}
			if (authorizedScopes.contains(requested)) {
				previouslyApprovedScopes.add(toScopeOption(requested, apiScopeDescriptions));
			}
			else {
				scopesToApprove.add(toScopeOption(requested, apiScopeDescriptions));
			}
		}

		String clientDisplayName = StringUtils.hasText(registeredClient.getClientName())
				? registeredClient.getClientName()
				: registeredClient.getClientId();
		String formAction = StringUtils.hasText(userCode)
				? "/realms/" + realm.name() + "/oauth2/device_verification"
				: "/realms/" + realm.name() + "/oauth2/authorize";

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("clientId", registeredClient.getClientId());
		model.addAttribute("clientName", clientDisplayName);
		model.addAttribute("principalName", principal.getUsername());
		model.addAttribute("state", state);
		model.addAttribute("userCode", StringUtils.hasText(userCode) ? userCode.trim() : null);
		model.addAttribute("formAction", formAction);
		model.addAttribute("scopesToApprove", scopesToApprove);
		model.addAttribute("previouslyApprovedScopes", previouslyApprovedScopes);
		model.addAttribute("openidRequested", requestedScopes.contains(OidcScopes.OPENID));
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		return "pages/consent";
	}

	private ConsentScopeOption toScopeOption(String scope, Map<String, String> apiScopeDescriptions) {
		if (KNOWN_SCOPES.contains(scope)) {
			return new ConsentScopeOption(
					scope,
					this.localizer.text("consent.scope." + scope + ".label"),
					this.localizer.text("consent.scope." + scope + ".description")
			);
		}
		String apiDescription = apiScopeDescriptions.get(scope);
		return new ConsentScopeOption(
				scope,
				scope,
				StringUtils.hasText(apiDescription)
						? apiDescription
						: this.localizer.text("consent.scope.custom.description")
		);
	}

	private static WardenUserDetails requirePrincipalInRealm(Authentication authentication, Realm realm) {
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authentication required");
		}
		if (!realm.id().equals(userDetails.getRealmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm consent access denied");
		}
		return userDetails;
	}

}
