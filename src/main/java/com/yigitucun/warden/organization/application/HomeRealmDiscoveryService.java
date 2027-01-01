package com.yigitucun.warden.organization.application;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.ClientIdentityProviderSummary;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Tenant-scoped Home Realm Discovery (HRD) routing service for Identifier-First Login.
 *
 * <p>Resolves an email identifier strictly against verified, discovery-enabled organization
 * domains in the current realm, intersects organization and client authentication policies,
 * and produces a deterministic routing decision without enumerating local users or unverified domains.
 */
@Service
@Transactional(readOnly = true)
public class HomeRealmDiscoveryService {

	public static final int MAX_IDENTIFIER_LENGTH = 254;

	private static final Comparator<ClientIdentityProviderSummary> PROVIDER_ORDER = Comparator
			.comparing(ClientIdentityProviderSummary::alias, String.CASE_INSENSITIVE_ORDER)
			.thenComparing(ClientIdentityProviderSummary::displayName, String.CASE_INSENSITIVE_ORDER);

	private final RealmService realmService;
	private final OrganizationDomainLookup organizationDomainLookup;
	private final OrganizationLookup organizationLookup;
	private final ClientConnectionService clientConnectionService;
	private final OAuth2ClientService clientService;

	public HomeRealmDiscoveryService(
			RealmService realmService,
			OrganizationDomainLookup organizationDomainLookup,
			OrganizationLookup organizationLookup,
			ClientConnectionService clientConnectionService,
			OAuth2ClientService clientService
	) {
		this.realmService = realmService;
		this.organizationDomainLookup = organizationDomainLookup;
		this.organizationLookup = organizationLookup;
		this.clientConnectionService = clientConnectionService;
		this.clientService = clientService;
	}

	public HomeRealmDiscoveryResult discover(UUID realmId, String rawIdentifier) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		Realm realm = this.realmService.findById(realmId).orElse(null);
		return discover(realm, rawIdentifier, null);
	}

	public HomeRealmDiscoveryResult discover(
			@Nullable Realm realm,
			@Nullable String rawIdentifier,
			@Nullable String pendingOAuth2ClientId
	) {
		String sanitized = sanitizeIdentifier(rawIdentifier);
		if (sanitized == null) {
			return HomeRealmDiscoveryResult.localCredentials("", null);
		}

		NormalizedEmail email = parseEmailIdentifier(sanitized);
		if (email == null) {
			// Plain usernames or non-email identifiers never match organization domains.
			return HomeRealmDiscoveryResult.localCredentials(sanitized, null);
		}

		if (realm == null || !realm.enabled()) {
			return HomeRealmDiscoveryResult.localCredentials(email.normalizedEmail(), email.normalizedEmail());
		}

		Optional<Organization> orgOpt = this.organizationDomainLookup.discoverByEmail(
				realm.id(), email.normalizedEmail());
		if (orgOpt.isEmpty()) {
			return HomeRealmDiscoveryResult.localCredentials(email.normalizedEmail(), email.normalizedEmail());
		}

		Organization org = orgOpt.get();
		OAuth2Client pendingClient = resolvePendingClient(realm.id(), pendingOAuth2ClientId);
		boolean applyOrgContext = pendingClient == null
				|| pendingClient.loginExperience() != ClientLoginExperience.INDIVIDUALS;

		if (pendingClient != null
				&& applyOrgContext
				&& !this.organizationLookup.isApplicationAllowed(realm.id(), org.id(), pendingClient)) {
			// Anti-enumeration fallback: behave identically to local credential step.
			return HomeRealmDiscoveryResult.localCredentials(email.normalizedEmail(), email.normalizedEmail());
		}

		EffectiveClientConnections baseConnections =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingOAuth2ClientId);
		EffectiveClientConnections orgConnections =
				this.organizationLookup.intersectOrganizationConnections(realm, org.id(), baseConnections);

		List<DiscoveredIdentityProvider> ssoProviders = toDiscoveredProviders(
				orgConnections.allowedIdentityProviders());
		boolean localPasswordAllowed = orgConnections.passwordAllowed();
		boolean localPasskeyAllowed = orgConnections.passkeyAllowed();
		boolean localAuthAllowed = localPasswordAllowed || localPasskeyAllowed;

		if (ssoProviders.isEmpty()) {
			// No enabled org SSO connections -> proceed cleanly to standard local credential step.
			return HomeRealmDiscoveryResult.localCredentials(email.normalizedEmail(), email.normalizedEmail());
		}

		if (ssoProviders.size() == 1 && !localAuthAllowed) {
			return HomeRealmDiscoveryResult.directSsoRedirect(
					email.normalizedEmail(),
					email.normalizedEmail(),
					email.domain(),
					org,
					ssoProviders.getFirst(),
					applyOrgContext
			);
		}

		return HomeRealmDiscoveryResult.organizationChooser(
				email.normalizedEmail(),
				email.normalizedEmail(),
				email.domain(),
				org,
				ssoProviders,
				localPasswordAllowed,
				localPasskeyAllowed,
				applyOrgContext
		);
	}

	/**
	 * Re-evaluates live organization and connection policy when rendering Step 2B chooser state.
	 */
	public Optional<HomeRealmDiscoveryResult> resolveChooserForOrganization(
			Realm realm,
			UUID organizationId,
			String identifier,
			@Nullable String loginHint,
			@Nullable String pendingOAuth2ClientId
	) {
		if (realm == null || !realm.enabled() || organizationId == null) {
			return Optional.empty();
		}
		Optional<Organization> orgOpt = this.organizationLookup.findById(realm.id(), organizationId);
		if (orgOpt.isEmpty()) {
			return Optional.empty();
		}
		Organization org = orgOpt.get();
		OAuth2Client pendingClient = resolvePendingClient(realm.id(), pendingOAuth2ClientId);
		boolean applyOrgContext = pendingClient == null
				|| pendingClient.loginExperience() != ClientLoginExperience.INDIVIDUALS;

		if (pendingClient != null
				&& applyOrgContext
				&& !this.organizationLookup.isApplicationAllowed(realm.id(), org.id(), pendingClient)) {
			return Optional.empty();
		}

		EffectiveClientConnections baseConnections =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingOAuth2ClientId);
		EffectiveClientConnections orgConnections =
				this.organizationLookup.intersectOrganizationConnections(realm, org.id(), baseConnections);

		List<DiscoveredIdentityProvider> ssoProviders = toDiscoveredProviders(
				orgConnections.allowedIdentityProviders());
		if (ssoProviders.isEmpty()) {
			return Optional.empty();
		}

		return Optional.of(HomeRealmDiscoveryResult.organizationChooser(
				identifier,
				loginHint,
				null,
				org,
				ssoProviders,
				orgConnections.passwordAllowed(),
				orgConnections.passkeyAllowed(),
				applyOrgContext
		));
	}

	public static @Nullable String sanitizeIdentifier(@Nullable String raw) {
		if (raw == null) {
			return null;
		}
		String trimmed = raw.trim();
		if (trimmed.isEmpty() || trimmed.length() > MAX_IDENTIFIER_LENGTH) {
			return null;
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (Character.isISOControl(c)) {
				return null;
			}
		}
		return trimmed;
	}

	public static @Nullable NormalizedEmail parseEmailIdentifier(@Nullable String identifier) {
		String sanitized = sanitizeIdentifier(identifier);
		if (sanitized == null) {
			return null;
		}
		int atIndex = sanitized.indexOf('@');
		if (atIndex <= 0 || atIndex != sanitized.lastIndexOf('@') || atIndex == sanitized.length() - 1) {
			return null;
		}
		String localPart = sanitized.substring(0, atIndex);
		for (int i = 0; i < localPart.length(); i++) {
			if (Character.isWhitespace(localPart.charAt(i))) {
				return null;
			}
		}
		Optional<String> normalizedDomainOpt = OrganizationDomainValidator.extractDomainFromEmail(sanitized);
		if (normalizedDomainOpt.isEmpty()) {
			return null;
		}
		String domain = normalizedDomainOpt.get();
		String normalizedEmail = localPart + "@" + domain;
		if (normalizedEmail.length() > MAX_IDENTIFIER_LENGTH) {
			return null;
		}
		return new NormalizedEmail(normalizedEmail, domain);
	}

	private @Nullable OAuth2Client resolvePendingClient(UUID realmId, @Nullable String pendingOAuth2ClientId) {
		if (pendingOAuth2ClientId == null || pendingOAuth2ClientId.isBlank()) {
			return null;
		}
		return this.clientService.findByClientId(realmId, pendingOAuth2ClientId.trim())
				.filter(OAuth2Client::enabled)
				.orElse(null);
	}

	private static List<DiscoveredIdentityProvider> toDiscoveredProviders(List<ClientIdentityProviderSummary> providers) {
		if (providers == null || providers.isEmpty()) {
			return List.of();
		}
		return providers.stream()
				.filter(ClientIdentityProviderSummary::enabled)
				.sorted(PROVIDER_ORDER)
				.map(idp -> new DiscoveredIdentityProvider(
						idp.id(),
						idp.alias(),
						idp.displayName(),
						idp.iconName(),
						idp.oidc()
				))
				.toList();
	}

	public record NormalizedEmail(String normalizedEmail, String domain) {
	}

}
