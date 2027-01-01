package com.yigitucun.warden.organization;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.ClientIdentityProviderSummary;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.organization.application.OrganizationBrandingValidator;
import com.yigitucun.warden.organization.application.OrganizationMemberCandidateResult;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.organization.infrastructure.OrganizationConnectionRepository;
import com.yigitucun.warden.organization.infrastructure.OrganizationQueryRepository;
import com.yigitucun.warden.organization.infrastructure.OrganizationRepository;
import com.yigitucun.warden.organization.infrastructure.OrganizationRoleRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class OrganizationCoreUnitTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-01-01T12:00:00Z");

	private OrganizationRepository organizationRepository;
	private OrganizationQueryRepository queryRepository;
	private OrganizationRoleRepository roleRepository;
	private OrganizationConnectionRepository connectionRepository;
	private RealmService realmService;
	private UserService userService;
	private GroupService groupService;
	private OAuth2ClientService clientService;
	private IdentityProviderService identityProviderService;
	private OrganizationService service;
	private OrganizationBrandingValidator brandingValidator;

	@BeforeEach
	void setUp() {
		this.organizationRepository = mock(OrganizationRepository.class);
		this.queryRepository = mock(OrganizationQueryRepository.class);
		this.roleRepository = mock(OrganizationRoleRepository.class);
		this.connectionRepository = mock(OrganizationConnectionRepository.class);
		this.realmService = mock(RealmService.class);
		this.userService = mock(UserService.class);
		this.groupService = mock(GroupService.class);
		this.clientService = mock(OAuth2ClientService.class);
		this.identityProviderService = mock(IdentityProviderService.class);
		this.brandingValidator = new OrganizationBrandingValidator();

		this.service = createService();
	}

	private OrganizationService createService() {
		try {
			var ctor = OrganizationService.class.getDeclaredConstructor(
					OrganizationRepository.class,
					OrganizationQueryRepository.class,
					OrganizationRoleRepository.class,
					OrganizationConnectionRepository.class,
					RealmService.class,
					UserService.class,
					GroupService.class,
					OAuth2ClientService.class,
					IdentityProviderService.class,
					Clock.class,
					SecureRandom.class
			);
			ctor.setAccessible(true);
			return ctor.newInstance(
					this.organizationRepository,
					this.queryRepository,
					this.roleRepository,
					this.connectionRepository,
					this.realmService,
					this.userService,
					this.groupService,
					this.clientService,
					this.identityProviderService,
					Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
					new SecureRandom()
			);
		}
		catch (ReflectiveOperationException ex) {
			throw new IllegalStateException("Failed to instantiate OrganizationService for unit test", ex);
		}
	}

	@Test
	void normalizesValidNamesAndDisplayNamesAndRejectsInvalidOnes() {
		assertThat(OrganizationService.normalizeName("  Acme_Corp-123  ")).isEqualTo("acme_corp-123");
		assertThat(OrganizationService.normalizeName("0org")).isEqualTo("0org");
		assertThat(OrganizationService.normalizeDisplayName("  Acme Corporation  ")).isEqualTo("Acme Corporation");

		assertThatThrownBy(() -> OrganizationService.normalizeName(null))
				.isInstanceOf(OrganizationValidationException.class);
		assertThatThrownBy(() -> OrganizationService.normalizeName("   "))
				.isInstanceOf(OrganizationValidationException.class);
		assertThatThrownBy(() -> OrganizationService.normalizeName("-starts-with-dash"))
				.isInstanceOf(OrganizationValidationException.class);
		assertThatThrownBy(() -> OrganizationService.normalizeName("bad slug!"))
				.isInstanceOf(OrganizationValidationException.class);
		assertThatThrownBy(() -> OrganizationService.normalizeName("a".repeat(65)))
				.isInstanceOf(OrganizationValidationException.class);

		assertThatThrownBy(() -> OrganizationService.normalizeDisplayName("   "))
				.isInstanceOf(OrganizationValidationException.class);
		assertThatThrownBy(() -> OrganizationService.normalizeDisplayName("Line\nBreak"))
				.isInstanceOf(OrganizationValidationException.class);
		assertThatThrownBy(() -> OrganizationService.normalizeDisplayName("x".repeat(121)))
				.isInstanceOf(OrganizationValidationException.class);
	}

	@Test
	void validatesLogoUrlsAndHexColorsStrictly() {
		assertThat(OrganizationBrandingValidator.normalizeLogoUrl(null)).isNull();
		assertThat(OrganizationBrandingValidator.normalizeLogoUrl("   ")).isNull();
		assertThat(OrganizationBrandingValidator.normalizeLogoUrl("https://cdn.acme.test/logo.svg"))
				.isEqualTo("https://cdn.acme.test/logo.svg");
		assertThat(OrganizationBrandingValidator.normalizeLogoUrl("/images/org-logo.png"))
				.isEqualTo("/images/org-logo.png");

		assertThat(OrganizationBrandingValidator.normalizeHexColor(null, "Primary color")).isNull();
		assertThat(OrganizationBrandingValidator.normalizeHexColor("  #AABBCC ", "Primary color")).isEqualTo("#aabbcc");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"javascript:alert(1)",
			"data:image/svg+xml;base64,PHN2Zz4=",
			"http://cdn.acme.test/logo.png",
			"//evil.test/logo.png",
			"https://user:pass@cdn.acme.test/logo.png",
			"https://cdn.acme.test/has space.png",
			"https://cdn.acme.test/back\\slash.png",
			"https://cdn.acme.test/\u0007bell.png"
	})
	void rejectsUnsafeLogoUrls(String unsafeUrl) {
		assertThatThrownBy(() -> OrganizationBrandingValidator.normalizeLogoUrl(unsafeUrl))
				.isInstanceOf(OrganizationValidationException.class);
	}

	@Test
	void rejectsOversizedLogoUrlAndInvalidHexColors() {
		String tooLong = "https://cdn.acme.test/" + "a".repeat(2048);
		assertThatThrownBy(() -> OrganizationBrandingValidator.normalizeLogoUrl(tooLong))
				.isInstanceOf(OrganizationValidationException.class);

		for (String badColor : List.of("#fff", "red", "123456", "#12345g", "#123456;background:red")) {
			assertThatThrownBy(() -> OrganizationBrandingValidator.normalizeHexColor(badColor, "Primary color"))
					.isInstanceOf(OrganizationValidationException.class);
		}
	}

	@Test
	void rendersCspSafeCssWithComputedContrastForeground() {
		Organization darkPrimaryOrg = new Organization(
				UUID.randomUUID(), "org_0123456789ABCDEF", UUID.randomUUID(), "acme", "Acme",
				null, "#112233", "#fafafa", ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW
		);
		String darkCss = this.brandingValidator.renderCss(darkPrimaryOrg);
		assertThat(darkCss)
				.contains(":root:not(.dark) {")
				.contains(".dark {")
				.contains("--primary: #112233;")
				.contains("--primary-foreground: #ffffff;")
				.contains("--background: #fafafa;");

		Organization lightPrimaryOrg = new Organization(
				UUID.randomUUID(), "org_0123456789ABCDEG", UUID.randomUUID(), "bright", "Bright",
				null, "#ffee00", null, ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW
		);
		String lightCss = this.brandingValidator.renderCss(lightPrimaryOrg);
		assertThat(lightCss)
				.contains("--primary: #ffee00;")
				.contains("--primary-foreground: #0a0a0a;")
				.doesNotContain("--background:");

		Organization emptyOrg = Organization.create("org_0123456789ABCDEH", UUID.randomUUID(), "plain", "Plain", FIXED_NOW);
		assertThat(this.brandingValidator.renderCss(emptyOrg)).isEmpty();
	}

	@Test
	void intersectOrganizationConnectionsFailsClosedAndStrictlyIntersects() {
		UUID realmId = UUID.randomUUID();
		UUID orgId = UUID.randomUUID();
		UUID idpAId = UUID.randomUUID();
		UUID idpBId = UUID.randomUUID();
		Realm realm = new Realm(realmId, "acme", "Acme", true, FIXED_NOW, FIXED_NOW)
				.withPasskeysEnabled(true, FIXED_NOW);
		Organization org = Organization.create("org_0123456789ABCDEF", realmId, "acme", "Acme", FIXED_NOW);
		ClientIdentityProviderSummary idpA = new ClientIdentityProviderSummary(
				idpAId, "google", "Google", "GOOGLE", "google", true, true);
		ClientIdentityProviderSummary idpB = new ClientIdentityProviderSummary(
				idpBId, "github", "GitHub", "GITHUB", "github", false, true);

		EffectiveClientConnections base = new EffectiveClientConnections(
				UUID.randomUUID(), "web-app", true, true, List.of(idpA, idpB));

		// Missing org fails closed
		when(this.organizationRepository.findByRealmIdAndId(realmId, orgId)).thenReturn(Optional.empty());
		EffectiveClientConnections missingOrgResult =
				this.service.intersectOrganizationConnections(realm, orgId, base);
		assertThat(missingOrgResult.passwordAllowed()).isFalse();
		assertThat(missingOrgResult.passkeyAllowed()).isFalse();
		assertThat(missingOrgResult.allowedIdentityProviders()).isEmpty();

		// Zero enabled org connections fails closed
		when(this.organizationRepository.findByRealmIdAndId(realmId, orgId)).thenReturn(Optional.of(org));
		when(this.connectionRepository.findAllByRealmIdAndOrganizationIdAndEnabledTrue(realmId, orgId))
				.thenReturn(List.of());
		EffectiveClientConnections zeroConnResult =
				this.service.intersectOrganizationConnections(realm, orgId, base);
		assertThat(zeroConnResult.passwordAllowed()).isFalse();
		assertThat(zeroConnResult.passkeyAllowed()).isFalse();
		assertThat(zeroConnResult.allowedIdentityProviders()).isEmpty();

		// Strict intersection: org enables PASSKEY and IDP A only; base allows PASSWORD, PASSKEY, IDP A, IDP B
		when(this.connectionRepository.findAllByRealmIdAndOrganizationIdAndEnabledTrue(realmId, orgId))
				.thenReturn(List.of(
						OrganizationConnection.forPasskey(realmId, orgId, true, FIXED_NOW),
						OrganizationConnection.forIdp(realmId, orgId, idpAId, true, FIXED_NOW)
				));
		EffectiveClientConnections intersected =
				this.service.intersectOrganizationConnections(realm, orgId, base);
		assertThat(intersected.passwordAllowed()).isFalse();
		assertThat(intersected.passkeyAllowed()).isTrue();
		assertThat(intersected.allowedIdentityProviders())
				.extracting(ClientIdentityProviderSummary::id)
				.containsExactly(idpAId);

		// Realm with passkeys disabled suppresses passkey even if org enables it
		Realm noPasskeysRealm = realm.withPasskeysEnabled(false, FIXED_NOW);
		EffectiveClientConnections noPasskeysResult =
				this.service.intersectOrganizationConnections(noPasskeysRealm, orgId, base);
		assertThat(noPasskeysResult.passkeyAllowed()).isFalse();
		assertThat(noPasskeysResult.allowedIdentityProviders())
				.extracting(ClientIdentityProviderSummary::id)
				.containsExactly(idpAId);
	}

	@Test
	void evaluatesIsApplicationAllowedAndIsM2mClientAuthorizedRules() {
		UUID realmId = UUID.randomUUID();
		UUID otherRealmId = UUID.randomUUID();
		UUID orgId = UUID.randomUUID();

		Organization blockOrg = new Organization(
				orgId, "org_0123456789ABCDEF", realmId, "acme", "Acme",
				null, null, null, ThirdPartyAccessPolicy.BLOCK, true, FIXED_NOW, FIXED_NOW);

		OAuth2Client firstParty = client(UUID.randomUUID(), realmId, "first-party", true, true, List.of("authorization_code"), false);
		OAuth2Client thirdParty = client(UUID.randomUUID(), realmId, "third-party", false, true, List.of("authorization_code"), false);
		OAuth2Client disabled = client(UUID.randomUUID(), realmId, "disabled", true, false, List.of("authorization_code"), false);
		OAuth2Client crossRealm = client(UUID.randomUUID(), otherRealmId, "cross", true, true, List.of("authorization_code"), false);

		when(this.organizationRepository.findByRealmIdAndId(realmId, orgId)).thenReturn(Optional.of(blockOrg));
		when(this.queryRepository.isApplicationLinked(realmId, orgId, firstParty.id())).thenReturn(true);

		assertThat(this.service.isApplicationAllowed(realmId, orgId, null)).isFalse();
		assertThat(this.service.isApplicationAllowed(realmId, orgId, disabled)).isFalse();
		assertThat(this.service.isApplicationAllowed(realmId, orgId, crossRealm)).isFalse();
		assertThat(this.service.isApplicationAllowed(realmId, orgId, thirdParty)).isFalse();
		assertThat(this.service.isApplicationAllowed(realmId, orgId, firstParty)).isTrue();

		when(this.queryRepository.isApplicationLinked(realmId, orgId, firstParty.id())).thenReturn(false);
		assertThat(this.service.isApplicationAllowed(realmId, orgId, firstParty)).isFalse();

		Organization allowAllOrg = blockOrg.withApplicationPolicy(ThirdPartyAccessPolicy.ALLOW, false, FIXED_NOW);
		when(this.organizationRepository.findByRealmIdAndId(realmId, orgId)).thenReturn(Optional.of(allowAllOrg));
		assertThat(this.service.isApplicationAllowed(realmId, orgId, thirdParty)).isTrue();
		assertThat(this.service.isApplicationAllowed(realmId, orgId, firstParty)).isTrue();

		OAuth2Client m2mAny = client(UUID.randomUUID(), realmId, "m2m-any", true, true, List.of("client_credentials"), true);
		OAuth2Client m2mExplicit = client(UUID.randomUUID(), realmId, "m2m-explicit", true, true, List.of("client_credentials"), false);
		OAuth2Client m2mDisabled = client(UUID.randomUUID(), realmId, "m2m-disabled", true, false, List.of("client_credentials"), true);
		when(this.queryRepository.hasExplicitM2mAccess(realmId, orgId, m2mExplicit.id())).thenReturn(true);

		assertThat(this.service.isM2mClientAuthorized(realmId, orgId, null)).isFalse();
		assertThat(this.service.isM2mClientAuthorized(realmId, orgId, firstParty)).isFalse();
		assertThat(this.service.isM2mClientAuthorized(realmId, orgId, m2mDisabled)).isFalse();
		assertThat(this.service.isM2mClientAuthorized(realmId, orgId, crossRealm)).isFalse();
		assertThat(this.service.isM2mClientAuthorized(realmId, orgId, m2mAny)).isTrue();
		assertThat(this.service.isM2mClientAuthorized(realmId, orgId, m2mExplicit)).isTrue();
	}

	@Test
	void parsesConnectionKeysSafely() {
		UUID realmId = UUID.randomUUID();
		UUID orgId = UUID.randomUUID();
		UUID idpId = UUID.randomUUID();

		when(this.queryRepository.isConnectionEnabled(realmId, orgId, ClientConnectionType.PASSWORD, null)).thenReturn(true);
		when(this.queryRepository.isConnectionEnabled(realmId, orgId, ClientConnectionType.PASSKEY, null)).thenReturn(false);
		when(this.queryRepository.isConnectionEnabled(realmId, orgId, ClientConnectionType.IDP, idpId)).thenReturn(true);

		assertThat(this.service.isConnectionEnabledForOrganization(realmId, orgId, "PASSWORD")).isTrue();
		assertThat(this.service.isConnectionEnabledForOrganization(realmId, orgId, "PASSKEY")).isFalse();
		assertThat(this.service.isConnectionEnabledForOrganization(realmId, orgId, "IDP:" + idpId)).isTrue();
		assertThat(this.service.isConnectionEnabledForOrganization(realmId, orgId, "IDP:not-a-uuid")).isFalse();
		assertThat(this.service.isConnectionEnabledForOrganization(realmId, orgId, "UNKNOWN")).isFalse();
		assertThat(this.service.isConnectionEnabledForOrganization(realmId, orgId, null)).isFalse();

		verify(this.queryRepository).isConnectionEnabled(eq(realmId), eq(orgId), eq(ClientConnectionType.IDP), eq(idpId));
		verify(this.queryRepository).isConnectionEnabled(any(), any(), eq(ClientConnectionType.PASSWORD), eq(null));
	}

	@Test
	void rejectsEnablingRealmDisabledPasskeyAndIdpConnectionsWhileAllowingDisableAndDelete() {
		UUID realmId = UUID.randomUUID();
		UUID orgId = UUID.randomUUID();
		UUID passkeyConnId = UUID.randomUUID();
		UUID idpId = UUID.randomUUID();
		UUID idpConnId = UUID.randomUUID();

		Realm passkeysOffRealm = new Realm(realmId, "acme", "Acme", true, FIXED_NOW, FIXED_NOW)
				.withPasskeysEnabled(false, FIXED_NOW);
		Organization org = Organization.create("org_0123456789ABCDEF", realmId, "acme", "Acme", FIXED_NOW);
		UUID realOrgId = org.id();
		IdentityProvider disabledIdp = new IdentityProvider(
				idpId, realmId, IdentityProviderType.GOOGLE, "google", "Google",
				false, "cid", "enc", "openid email", false, FIXED_NOW, FIXED_NOW);

		when(this.organizationRepository.findByRealmIdAndId(realmId, orgId)).thenReturn(Optional.of(org));
		when(this.realmService.getById(realmId)).thenReturn(passkeysOffRealm);
		when(this.identityProviderService.getById(realmId, idpId)).thenReturn(disabledIdp);

		// Adding PASSKEY when realm has passkeys disabled (enabled=true OR false) -> 422 validation exception with key
		assertThatThrownBy(() -> this.service.addConnection(
				realmId, orgId, ClientConnectionType.PASSKEY, null, true))
				.isInstanceOf(OrganizationValidationException.class)
				.satisfies(ex -> assertThat(((OrganizationValidationException) ex).messageKey())
						.isEqualTo("admin.organizations.connections.error.passkeyDisabledInRealm"));
		assertThatThrownBy(() -> this.service.addConnection(
				realmId, orgId, ClientConnectionType.PASSKEY, null, false))
				.isInstanceOf(OrganizationValidationException.class)
				.satisfies(ex -> assertThat(((OrganizationValidationException) ex).messageKey())
						.isEqualTo("admin.organizations.connections.error.passkeyDisabledInRealm"));

		// Adding disabled IdP (enabled=true OR false) -> 422 validation exception with key
		assertThatThrownBy(() -> this.service.addConnection(
				realmId, orgId, ClientConnectionType.IDP, idpId, true))
				.isInstanceOf(OrganizationValidationException.class)
				.satisfies(ex -> assertThat(((OrganizationValidationException) ex).messageKey())
						.isEqualTo("admin.organizations.connections.error.idpDisabledInRealm"));
		assertThatThrownBy(() -> this.service.addConnection(
				realmId, orgId, ClientConnectionType.IDP, idpId, false))
				.isInstanceOf(OrganizationValidationException.class)
				.satisfies(ex -> assertThat(((OrganizationValidationException) ex).messageKey())
						.isEqualTo("admin.organizations.connections.error.idpDisabledInRealm"));

		// Existing stale enabled PASSKEY row cannot be re-saved as enabled=true, but can be disabled and removed
		OrganizationConnection stalePasskey = new OrganizationConnection(
				passkeyConnId, realmId, realOrgId, ClientConnectionType.PASSKEY, null, true, FIXED_NOW, FIXED_NOW);
		when(this.connectionRepository.findByRealmIdAndOrganizationIdAndId(realmId, realOrgId, passkeyConnId))
				.thenReturn(Optional.of(stalePasskey));
		when(this.connectionRepository.save(any(OrganizationConnection.class)))
				.thenAnswer(inv -> inv.getArgument(0));

		assertThatThrownBy(() -> this.service.setConnectionEnabled(realmId, orgId, passkeyConnId, true))
				.isInstanceOf(OrganizationValidationException.class)
				.satisfies(ex -> assertThat(((OrganizationValidationException) ex).messageKey())
						.isEqualTo("admin.organizations.connections.error.passkeyDisabledInRealm"));

		OrganizationConnection disabledPasskey = this.service.setConnectionEnabled(realmId, orgId, passkeyConnId, false);
		assertThat(disabledPasskey.enabled()).isFalse();
		this.service.removeConnection(realmId, orgId, passkeyConnId);
		verify(this.connectionRepository).deleteByRealmIdAndOrganizationIdAndId(realmId, realOrgId, passkeyConnId);

		// Existing stale enabled IDP row cannot be re-saved as enabled=true, but can be disabled and removed
		OrganizationConnection staleIdp = new OrganizationConnection(
				idpConnId, realmId, realOrgId, ClientConnectionType.IDP, idpId, true, FIXED_NOW, FIXED_NOW);
		when(this.connectionRepository.findByRealmIdAndOrganizationIdAndId(realmId, realOrgId, idpConnId))
				.thenReturn(Optional.of(staleIdp));

		assertThatThrownBy(() -> this.service.setConnectionEnabled(realmId, orgId, idpConnId, true))
				.isInstanceOf(OrganizationValidationException.class)
				.satisfies(ex -> assertThat(((OrganizationValidationException) ex).messageKey())
						.isEqualTo("admin.organizations.connections.error.idpDisabledInRealm"));

		OrganizationConnection disabledIdpConn = this.service.setConnectionEnabled(realmId, orgId, idpConnId, false);
		assertThat(disabledIdpConn.enabled()).isFalse();
		this.service.removeConnection(realmId, orgId, idpConnId);
		verify(this.connectionRepository).deleteByRealmIdAndOrganizationIdAndId(realmId, realOrgId, idpConnId);

		// searchMemberCandidates clamps limit to DEFAULT_CANDIDATE_LIMIT (25) and detects hasMore
		when(this.queryRepository.findMemberCandidates(eq(realmId), eq(realOrgId), eq("ali"), eq(26)))
				.thenReturn(List.of());
		OrganizationMemberCandidateResult res = this.service.searchMemberCandidates(realmId, orgId, "ali", 100);
		assertThat(res.items()).isEmpty();
		assertThat(res.hasMore()).isFalse();
		verify(this.queryRepository).findMemberCandidates(eq(realmId), eq(realOrgId), eq("ali"), eq(26));
	}

	private static OAuth2Client client(
			UUID id,
			UUID realmId,
			String clientId,
			boolean firstParty,
			boolean enabled,
			List<String> grantTypes,
			boolean allowAnyOrgM2m
	) {
		return new OAuth2Client(
				id, realmId, clientId, null, clientId,
				List.of("client_secret_basic"), grantTypes, List.of(), List.of(), List.of("openid"),
				false, false, false, 900, 3600, enabled, OAuth2ApplicationType.GENERIC, firstParty,
				null, List.of(), null, null, null, null, null, null, null, null, null,
				null, allowAnyOrgM2m, false, FIXED_NOW, FIXED_NOW
		);
	}

}
