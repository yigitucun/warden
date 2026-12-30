package com.yigitucun.warden.organization;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.idp.domain.IdentityProviderProtocol;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.organization.application.DiscoveredIdentityProvider;
import com.yigitucun.warden.organization.application.HomeRealmDiscoveryResult;
import com.yigitucun.warden.organization.application.HomeRealmDiscoveryService;
import com.yigitucun.warden.organization.application.OrganizationDomainLookup;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class HomeRealmDiscoveryServiceTest {

	private static final Instant NOW = Instant.parse("2026-12-31T00:00:00Z");

	private RealmService realmService;
	private OrganizationDomainLookup domainLookup;
	private OrganizationLookup organizationLookup;
	private ClientConnectionService clientConnectionService;
	private OAuth2ClientService clientService;
	private HomeRealmDiscoveryService service;

	private Realm realm;
	private Organization org;
	private IdentityProvider oktaIdp;
	private IdentityProvider entraIdp;

	@BeforeEach
	void setUp() {
		this.realmService = mock(RealmService.class);
		this.domainLookup = mock(OrganizationDomainLookup.class);
		this.organizationLookup = mock(OrganizationLookup.class);
		this.clientConnectionService = mock(ClientConnectionService.class);
		this.clientService = mock(OAuth2ClientService.class);
		this.service = new HomeRealmDiscoveryService(
				this.realmService,
				this.domainLookup,
				this.organizationLookup,
				this.clientConnectionService,
				this.clientService
		);

		this.realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, NOW, NOW)
				.withHomeRealmDiscoveryEnabled(true, NOW);
		this.org = new Organization(
				UUID.randomUUID(), "org_Acme123456789012", this.realm.id(), "acme-org", "Acme Corp",
				null, null, null, ThirdPartyAccessPolicy.BLOCK, false, NOW, NOW
		);
		this.oktaIdp = createIdp(this.realm.id(), "okta", "Okta SSO", IdentityProviderProtocol.OIDC, true);
		this.entraIdp = createIdp(this.realm.id(), "entra", "Microsoft Entra", IdentityProviderProtocol.OIDC, true);

		when(this.realmService.findById(this.realm.id())).thenReturn(Optional.of(this.realm));
	}

	@Test
	void normalizesEmailIdentifiersAndIgnoresPlainUsernamesOrMalformedInputs() {
		assertThat(HomeRealmDiscoveryService.sanitizeIdentifier(null)).isNull();
		assertThat(HomeRealmDiscoveryService.sanitizeIdentifier("   ")).isNull();
		assertThat(HomeRealmDiscoveryService.sanitizeIdentifier("alice\r\nbob")).isNull();
		assertThat(HomeRealmDiscoveryService.sanitizeIdentifier("a".repeat(255))).isNull();

		HomeRealmDiscoveryService.NormalizedEmail normalized =
				HomeRealmDiscoveryService.parseEmailIdentifier("  Alice+Tag@ACME.EXAMPLE.  ");
		assertThat(normalized).isNotNull();
		assertThat(normalized.domain()).isEqualTo("acme.example");
		assertThat(normalized.normalizedEmail()).isEqualTo("Alice+Tag@acme.example");

		// Plain username never triggers domain lookup
		HomeRealmDiscoveryResult plainResult = this.service.discover(this.realm.id(), "  alice  ");
		assertThat(plainResult.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.LOCAL_CREDENTIALS);
		assertThat(plainResult.normalizedIdentifier()).isEqualTo("alice");
		assertThat(plainResult.loginHint()).isNull();
		verifyNoInteractions(this.domainLookup);

		// Malformed / multiple-@ / empty-domain / localhost emails never match an org domain
		for (String badEmail : List.of("a@b@acme.example", "alice@", "@acme.example", "alice@localhost", "a b@acme.example")) {
			HomeRealmDiscoveryResult res = this.service.discover(this.realm, badEmail, null);
			assertThat(res.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.LOCAL_CREDENTIALS);
			assertThat(res.loginHint()).isNull();
		}
		verifyNoInteractions(this.domainLookup);
	}

	@Test
	void singleEnabledOrgSsoWithoutLocalAuthReturnsDirectSsoRedirect() {
		when(this.domainLookup.discoverByEmail(this.realm.id(), "Alice@acme.example"))
				.thenReturn(Optional.of(this.org));
		EffectiveClientConnections base = new EffectiveClientConnections(
				null, null, true, true, List.of(this.oktaIdp));
		EffectiveClientConnections orgPolicy = new EffectiveClientConnections(
				null, null, false, false, List.of(this.oktaIdp));
		when(this.clientConnectionService.resolveEffectivePolicy(this.realm, null)).thenReturn(base);
		when(this.organizationLookup.intersectOrganizationConnections(this.realm, this.org.id(), base))
				.thenReturn(orgPolicy);

		HomeRealmDiscoveryResult result = this.service.discover(this.realm.id(), "  Alice@ACME.EXAMPLE. ");

		assertThat(result.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.DIRECT_SSO_REDIRECT);
		assertThat(result.normalizedIdentifier()).isEqualTo("Alice@acme.example");
		assertThat(result.loginHint()).isEqualTo("Alice@acme.example");
		assertThat(result.matchedDomain()).isEqualTo("acme.example");
		assertThat(result.organization()).isEqualTo(this.org);
		assertThat(result.applyOrganizationContext()).isTrue();
		assertThat(result.singleRedirectProvider())
				.extracting(DiscoveredIdentityProvider::alias, DiscoveredIdentityProvider::oidc)
				.containsExactly("okta", true);
		assertThat(result.internalBrokerLoginPath("acme")).isEqualTo("/realms/acme/broker/okta/login");
	}

	@Test
	void multipleOrgSsoProvidersReturnDeterministicChooser() {
		when(this.domainLookup.discoverByEmail(this.realm.id(), "alice@acme.example"))
				.thenReturn(Optional.of(this.org));
		EffectiveClientConnections base = new EffectiveClientConnections(
				null, null, true, true, List.of(this.oktaIdp, this.entraIdp));
		EffectiveClientConnections orgPolicy = new EffectiveClientConnections(
				null, null, false, false, List.of(this.oktaIdp, this.entraIdp));
		when(this.clientConnectionService.resolveEffectivePolicy(this.realm, null)).thenReturn(base);
		when(this.organizationLookup.intersectOrganizationConnections(this.realm, this.org.id(), base))
				.thenReturn(orgPolicy);

		HomeRealmDiscoveryResult result = this.service.discover(this.realm.id(), "alice@acme.example");

		assertThat(result.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.ORGANIZATION_CHOOSER);
		assertThat(result.localPasswordAllowed()).isFalse();
		assertThat(result.localPasskeyAllowed()).isFalse();
		assertThat(result.ssoProviders())
				.extracting(DiscoveredIdentityProvider::alias)
				.containsExactly("entra", "okta"); // Deterministic case-insensitive alias sort
	}

	@Test
	void singleOrgSsoWithLocalPasswordEnabledReturnsChooserWithBothOptions() {
		when(this.domainLookup.discoverByEmail(this.realm.id(), "alice@acme.example"))
				.thenReturn(Optional.of(this.org));
		EffectiveClientConnections base = new EffectiveClientConnections(
				null, null, true, false, List.of(this.oktaIdp));
		EffectiveClientConnections orgPolicy = new EffectiveClientConnections(
				null, null, true, false, List.of(this.oktaIdp));
		when(this.clientConnectionService.resolveEffectivePolicy(this.realm, null)).thenReturn(base);
		when(this.organizationLookup.intersectOrganizationConnections(this.realm, this.org.id(), base))
				.thenReturn(orgPolicy);

		HomeRealmDiscoveryResult result = this.service.discover(this.realm.id(), "alice@acme.example");

		assertThat(result.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.ORGANIZATION_CHOOSER);
		assertThat(result.localPasswordAllowed()).isTrue();
		assertThat(result.localPasskeyAllowed()).isFalse();
		assertThat(result.ssoProviders()).extracting(DiscoveredIdentityProvider::alias).containsExactly("okta");
	}

	@Test
	void verifiedOrgWithoutEnabledSsoFallsBackToLocalCredentialsAntiEnumeration() {
		when(this.domainLookup.discoverByEmail(this.realm.id(), "alice@acme.example"))
				.thenReturn(Optional.of(this.org));
		EffectiveClientConnections base = new EffectiveClientConnections(null, null, true, true, List.of());
		EffectiveClientConnections orgPolicy = new EffectiveClientConnections(null, null, true, false, List.of());
		when(this.clientConnectionService.resolveEffectivePolicy(this.realm, null)).thenReturn(base);
		when(this.organizationLookup.intersectOrganizationConnections(this.realm, this.org.id(), base))
				.thenReturn(orgPolicy);

		HomeRealmDiscoveryResult result = this.service.discover(this.realm.id(), "alice@acme.example");

		assertThat(result.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.LOCAL_CREDENTIALS);
		assertThat(result.organization()).isNull();
		assertThat(result.ssoProviders()).isEmpty();
	}

	@Test
	void respectsApplicationPolicyAndClientLoginExperienceAndDisabledRealm() {
		// Disabled realm -> local credentials without domain lookup
		Realm disabledRealm = this.realm.withEnabled(false, NOW);
		HomeRealmDiscoveryResult disabledRes = this.service.discover(disabledRealm, "alice@acme.example", null);
		assertThat(disabledRes.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.LOCAL_CREDENTIALS);
		verify(this.domainLookup, never()).discoverByEmail(eq(disabledRealm.id()), any());

		// BOTH client disallowed by organization -> falls back to LOCAL_CREDENTIALS
		OAuth2Client bothClient = createClient(this.realm.id(), "portal", ClientLoginExperience.BOTH);
		when(this.domainLookup.discoverByEmail(this.realm.id(), "alice@acme.example"))
				.thenReturn(Optional.of(this.org));
		when(this.clientService.findByClientId(this.realm.id(), "portal")).thenReturn(Optional.of(bothClient));
		when(this.organizationLookup.isApplicationAllowed(this.realm.id(), this.org.id(), bothClient))
				.thenReturn(false);

		HomeRealmDiscoveryResult blockedAppRes = this.service.discover(this.realm, "alice@acme.example", "portal");
		assertThat(blockedAppRes.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.LOCAL_CREDENTIALS);
		assertThat(blockedAppRes.organization()).isNull();

		// INDIVIDUALS client -> routes to org SSO without setting org context
		OAuth2Client indClient = createClient(this.realm.id(), "ind-app", ClientLoginExperience.INDIVIDUALS);
		when(this.clientService.findByClientId(this.realm.id(), "ind-app")).thenReturn(Optional.of(indClient));
		EffectiveClientConnections base = new EffectiveClientConnections(
				indClient.id(), "ind-app", true, false, List.of(this.oktaIdp));
		EffectiveClientConnections orgPolicy = new EffectiveClientConnections(
				indClient.id(), "ind-app", false, false, List.of(this.oktaIdp));
		when(this.clientConnectionService.resolveEffectivePolicy(this.realm, "ind-app")).thenReturn(base);
		when(this.organizationLookup.intersectOrganizationConnections(this.realm, this.org.id(), base))
				.thenReturn(orgPolicy);

		HomeRealmDiscoveryResult indRes = this.service.discover(this.realm, "alice@acme.example", "ind-app");
		assertThat(indRes.outcome()).isEqualTo(HomeRealmDiscoveryResult.Outcome.DIRECT_SSO_REDIRECT);
		assertThat(indRes.applyOrganizationContext()).isFalse();
	}

	private static IdentityProvider createIdp(
			UUID realmId,
			String alias,
			String displayName,
			IdentityProviderProtocol protocol,
			boolean enabled
	) {
		return new IdentityProvider(
				UUID.randomUUID(),
				realmId,
				IdentityProviderType.OIDC,
				IdentityProviderPreset.OIDC.key(),
				protocol,
				alias,
				displayName,
				enabled,
				"client-id-" + alias,
				"enc-secret",
				"https://" + alias + ".example.com",
				"https://" + alias + ".example.com/authorize",
				"https://" + alias + ".example.com/token",
				"https://" + alias + ".example.com/userinfo",
				"https://" + alias + ".example.com/jwks",
				"openid email profile",
				"sub",
				"email",
				"name",
				true,
				NOW,
				NOW
		);
	}

	private static OAuth2Client createClient(UUID realmId, String clientId, ClientLoginExperience experience) {
		return new OAuth2Client(
				UUID.randomUUID(),
				realmId,
				clientId,
				"hash",
				clientId,
				List.of("client_secret_basic"),
				List.of("authorization_code"),
				List.of("https://app.example/cb"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				900,
				3600,
				true,
				OAuth2ApplicationType.REGULAR_WEB,
				true,
				null,
				List.of(),
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				experience,
				false,
				false,
				null,
				false,
				null,
				NOW,
				NOW
		);
	}

}
