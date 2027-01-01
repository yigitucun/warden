package com.yigitucun.warden.organization;

import java.lang.reflect.Method;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.oauth2.infrastructure.AuthorizationServerConfiguration;
import com.yigitucun.warden.oauth2.infrastructure.OrganizationGrantContext;
import com.yigitucun.warden.oauth2.infrastructure.OrganizationParameterSupport;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.organization.application.OrganizationDomainLookup;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.PendingOrganizationAuthContext;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.organization.web.OrganizationBrandingCssController;
import com.yigitucun.warden.organization.web.OrganizationDiscoveryController;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.application.WardenOrganizationPrincipalResolver;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.security.infrastructure.ClientConnectionLoginFilter;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.context.request.ServletWebRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class OrganizationAuthUnitTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-26T12:00:00Z");
	private static final String ORG_PUBLIC_ID = "org_AcmeTest00000001";

	@AfterEach
	void tearDown() {
		OrganizationGrantContext.clear();
		SecurityContextHolder.clearContext();
	}

	@Test
	void organizationParameterSupportValidatesValuesAndRejectsConflicts() {
		assertThat(OrganizationParameterSupport.extractOrganization(Map.of())).isEmpty();
		assertThat(OrganizationParameterSupport.extractOrganization(Map.of("organization", "acme"))).contains("acme");
		assertThat(OrganizationParameterSupport.extractOrganization(Map.of("organization", new String[] { "acme", "acme" })))
				.contains("acme");
		assertThat(OrganizationParameterSupport.extractOrganization(Map.of("organization", List.of(ORG_PUBLIC_ID))))
				.contains(ORG_PUBLIC_ID);

		assertThatThrownBy(() -> OrganizationParameterSupport.extractOrganization(Map.of("organization", "  ")))
				.isInstanceOf(OrganizationParameterSupport.InvalidOrganizationParameterException.class);
		assertThatThrownBy(() -> OrganizationParameterSupport.extractOrganization(
				Map.of("organization", new String[] { "acme", "globex" })))
				.isInstanceOf(OrganizationParameterSupport.InvalidOrganizationParameterException.class);
		assertThatThrownBy(() -> OrganizationParameterSupport.extractOrganization(
				Map.of("organization", "a".repeat(Organization.MAX_NAME_LENGTH + 1))))
				.isInstanceOf(OrganizationParameterSupport.InvalidOrganizationParameterException.class);
		assertThatThrownBy(() -> OrganizationParameterSupport.extractOrganization(
				Map.of("organization", "acme corp")))
				.isInstanceOf(OrganizationParameterSupport.InvalidOrganizationParameterException.class);
		assertThatThrownBy(() -> OrganizationParameterSupport.extractOrganization(Map.of("organization", 123)))
				.isInstanceOf(OrganizationParameterSupport.InvalidOrganizationParameterException.class);
	}

	@Test
	void organizationBrandingCssControllerValidatesHexColorsAndHandlesEtagAnd404() {
		OrganizationLookup lookup = mock(OrganizationLookup.class);
		OrganizationBrandingCssController controller = new OrganizationBrandingCssController(lookup);
		Realm realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		Organization org = new Organization(
				UUID.randomUUID(), ORG_PUBLIC_ID, realm.id(), "acme-org", "Acme Org",
				null, "#1D4ED8", "#f8fafc", ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW
		);
		Organization injected = new Organization(
				UUID.randomUUID(), "org_BadColor00000001", realm.id(), "bad-org", "Bad Org",
				null, "red; background:url(javascript:alert(1))", "invalid",
				ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW
		);
		when(lookup.findByIdentifier(realm.id(), ORG_PUBLIC_ID)).thenReturn(Optional.of(org));
		when(lookup.findByIdentifier(realm.id(), "org_BadColor00000001")).thenReturn(Optional.of(injected));
		when(lookup.findByIdentifier(realm.id(), "org_Missing000000001")).thenReturn(Optional.empty());

		RealmContext.callWith(realm, () -> {
			ServletWebRequest webReq = new ServletWebRequest(new MockHttpServletRequest(), new MockHttpServletResponse());
			ResponseEntity<String> ok = controller.brandingCss(ORG_PUBLIC_ID, webReq);
			assertThat(ok.getStatusCode()).isEqualTo(HttpStatus.OK);
			assertThat(ok.getBody())
					.contains(":root:not(.dark)")
					.contains(".dark")
					.contains("--primary: #1d4ed8;")
					.contains("--primary-foreground:")
					.contains("--background: #f8fafc;");
			assertThat(ok.getHeaders().getETag()).isNotBlank();

			MockHttpServletRequest conditionalReq = new MockHttpServletRequest();
			conditionalReq.addHeader("If-None-Match", ok.getHeaders().getETag());
			ResponseEntity<String> notModified = controller.brandingCss(
					ORG_PUBLIC_ID, new ServletWebRequest(conditionalReq, new MockHttpServletResponse()));
			assertThat(notModified.getStatusCode()).isEqualTo(HttpStatus.NOT_MODIFIED);

			ResponseEntity<String> emptyCss = controller.brandingCss(
					"org_BadColor00000001",
					new ServletWebRequest(new MockHttpServletRequest(), new MockHttpServletResponse()));
			assertThat(emptyCss.getStatusCode()).isEqualTo(HttpStatus.OK);
			assertThat(emptyCss.getBody()).isEmpty();

			ResponseEntity<String> missing = controller.brandingCss(
					"org_Missing000000001",
					new ServletWebRequest(new MockHttpServletRequest(), new MockHttpServletResponse()));
			assertThat(missing.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
			return null;
		});
	}

	@Test
	void organizationDiscoveryControllerSupportsEmailSlugAndPreventsEnumeration() {
		OrganizationLookup lookup = mock(OrganizationLookup.class);
		OrganizationDomainLookup domainLookup = mock(OrganizationDomainLookup.class);
		OAuth2ClientService clientService = mock(OAuth2ClientService.class);
		OrganizationAuthContextService authContextService = new OrganizationAuthContextService(
				lookup, clientService, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));
		OrganizationDiscoveryController controller = new OrganizationDiscoveryController(
				lookup, domainLookup, authContextService, clientService, new WardenOrganizationPrincipalResolver(), null);

		Realm realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		Organization org = new Organization(UUID.randomUUID(), ORG_PUBLIC_ID, realm.id(), "acme-org", "Acme Org",
				null, null, null, ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW);
		OAuth2Client b2bClient = createClient(realm.id(), "b2b-app", ClientLoginExperience.BUSINESS_USERS);

		when(clientService.findByClientId(realm.id(), "b2b-app")).thenReturn(Optional.of(b2bClient));
		when(domainLookup.discoverByEmail(realm.id(), "alice@acme.test")).thenReturn(Optional.of(org));
		when(lookup.findByIdentifier(realm.id(), "acme-org")).thenReturn(Optional.of(org));
		when(lookup.isApplicationAllowed(realm.id(), org.id(), b2bClient)).thenReturn(true);

		Organization finalOrg = org;
		DefaultCsrfToken csrf = new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "tok");
		RealmContext.callWith(realm, () -> {
			// Email discovery succeeds
			MockHttpServletRequest emailReq = new MockHttpServletRequest("POST", "/realms/acme/login/organization");
			emailReq.getSession(true).setAttribute("SPRING_SECURITY_SAVED_REQUEST",
					savedAuthorizeRequest("/realms/acme/oauth2/authorize", "b2b-app", null));
			String view = controller.submitDiscovery("alice@acme.test", csrf, emailReq, new ExtendedModelMap());
			assertThat(view).isEqualTo("redirect:/realms/acme/login");
			PendingOrganizationAuthContext pending = (PendingOrganizationAuthContext)
					emailReq.getSession(false).getAttribute(PendingOrganizationAuthContext.SESSION_ATTRIBUTE);
			assertThat(pending).isNotNull();
			assertThat(pending.organizationId()).isEqualTo(finalOrg.id());
			assertThat(pending.clientId()).isEqualTo("b2b-app");

			// Clear removes pending org context
			String clearView = controller.clearDiscovery(emailReq);
			assertThat(clearView).isEqualTo("redirect:/realms/acme/login");
			assertThat(emailReq.getSession(false).getAttribute(PendingOrganizationAuthContext.SESSION_ATTRIBUTE)).isNull();

			// Unknown org returns generic error without setting session attribute
			MockHttpServletRequest missingReq = new MockHttpServletRequest("POST", "/realms/acme/login/organization");
			ExtendedModelMap missingModel = new ExtendedModelMap();
			String missingView = controller.submitDiscovery("unknown-org", csrf, missingReq, missingModel);
			assertThat(missingView).isEqualTo("pages/login_org_discovery");
			assertThat(missingModel.get("errorMessage")).isEqualTo("Organization not found or unavailable for this application.");
			assertThat(missingReq.getSession(false)).isNull();

			// Authenticated non-member receives the exact same generic error
			UUID nonMemberId = UUID.randomUUID();
			WardenUserDetails details = new WardenUserDetails(realm.id(), nonMemberId, "bob", null, true, List.of());
			SecurityContextHolder.getContext().setAuthentication(
					UsernamePasswordAuthenticationToken.authenticated(details, null, details.getAuthorities()));
			when(lookup.isEffectiveMember(realm.id(), finalOrg.id(), nonMemberId)).thenReturn(false);

			MockHttpServletRequest nonMemberReq = new MockHttpServletRequest("POST", "/realms/acme/login/organization");
			ExtendedModelMap nonMemberModel = new ExtendedModelMap();
			String nonMemberView = controller.submitDiscovery("acme-org", csrf, nonMemberReq, nonMemberModel);
			assertThat(nonMemberView).isEqualTo("pages/login_org_discovery");
			assertThat(nonMemberModel.get("errorMessage")).isEqualTo(missingModel.get("errorMessage"));
			return null;
		});
	}

	@Test
	void organizationAuthContextServiceEnforcesLoginExperienceAndPrecedence() {
		OrganizationLookup lookup = mock(OrganizationLookup.class);
		OAuth2ClientService clientService = mock(OAuth2ClientService.class);
		OrganizationAuthContextService service = new OrganizationAuthContextService(
				lookup, clientService, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));

		Realm realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		Organization org = new Organization(UUID.randomUUID(), ORG_PUBLIC_ID, realm.id(), "acme-org", "Acme Org",
				null, null, null, ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW);
		OAuth2Client individuals = createClient(realm.id(), "ind-app", ClientLoginExperience.INDIVIDUALS);
		OAuth2Client business = createClient(realm.id(), "biz-app", ClientLoginExperience.BUSINESS_USERS);
		OAuth2Client both = createClient(realm.id(), "both-app", ClientLoginExperience.BOTH);

		when(clientService.findByClientId(realm.id(), "ind-app")).thenReturn(Optional.of(individuals));
		when(clientService.findByClientId(realm.id(), "biz-app")).thenReturn(Optional.of(business));
		when(clientService.findByClientId(realm.id(), "both-app")).thenReturn(Optional.of(both));
		when(lookup.findByIdentifier(realm.id(), "acme-org")).thenReturn(Optional.of(org));
		when(lookup.isApplicationAllowed(realm.id(), org.id(), business)).thenReturn(true);

		MockHttpServletRequest indReq = new MockHttpServletRequest();
		indReq.getSession(true).setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedAuthorizeRequest("/realms/acme/oauth2/authorize", "ind-app", "acme-org"));
		assertThat(service.resolve(realm, indReq).isDenied()).isTrue();

		MockHttpServletRequest bizNoOrgReq = new MockHttpServletRequest();
		bizNoOrgReq.getSession(true).setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedAuthorizeRequest("/realms/acme/oauth2/authorize", "biz-app", null));
		assertThat(service.resolve(realm, bizNoOrgReq).requiresDiscovery()).isTrue();

		MockHttpServletRequest bothNoOrgReq = new MockHttpServletRequest();
		bothNoOrgReq.getSession(true).setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedAuthorizeRequest("/realms/acme/oauth2/authorize", "both-app", null));
		assertThat(service.resolve(realm, bothNoOrgReq).status())
				.isEqualTo(ResolvedOrganizationAuthContext.Status.NONE);

		MockHttpServletRequest bizValidReq = new MockHttpServletRequest();
		bizValidReq.getSession(true).setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedAuthorizeRequest("/realms/acme/oauth2/authorize", "biz-app", "acme-org"));
		ResolvedOrganizationAuthContext resolved = service.resolve(realm, bizValidReq);
		assertThat(resolved.isActive()).isTrue();
		assertThat(resolved.organization()).isEqualTo(org);
		assertThat(resolved.explicitParameter()).isTrue();
	}

	@Test
	void jwtTokenCustomizerEmitsOrgClaimsOnlyWhenOrgContextPresent() throws Exception {
		GroupService groupService = mock(GroupService.class);
		UUID realmId = UUID.randomUUID();
		UUID userId = UUID.randomUUID();
		UUID orgId = UUID.randomUUID();
		when(groupService.findEffectiveRoleNamesByUser(realmId, userId)).thenReturn(List.of("realm-member"));

		AuthorizationServerConfiguration config = new AuthorizationServerConfiguration();
		Method method = AuthorizationServerConfiguration.class.getDeclaredMethod(
				"jwtTokenCustomizer", GroupService.class, OrganizationLookup.class);
		method.setAccessible(true);
		@SuppressWarnings("unchecked")
		OAuth2TokenCustomizer<JwtEncodingContext> customizer =
				(OAuth2TokenCustomizer<JwtEncodingContext>) method.invoke(config, groupService, null);

		WardenUserDetails details = new WardenUserDetails(realmId, userId, "alice", null, true, List.of("realm-member"));
		UsernamePasswordAuthenticationToken principal =
				UsernamePasswordAuthenticationToken.authenticated(details, null, details.getAuthorities());
		RegisteredClient client = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("app")
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("https://app.example/cb")
				.clientSettings(ClientSettings.builder().build())
				.build();

		// Non-org user token: no org claims
		JwtClaimsSet.Builder nonOrgClaims = JwtClaimsSet.builder();
		JwtEncodingContext nonOrgCtx = mock(JwtEncodingContext.class);
		when(nonOrgCtx.getTokenType()).thenReturn(OAuth2TokenType.ACCESS_TOKEN);
		when(nonOrgCtx.getAuthorizationGrantType()).thenReturn(AuthorizationGrantType.AUTHORIZATION_CODE);
		when(nonOrgCtx.getPrincipal()).thenReturn(principal);
		when(nonOrgCtx.getAuthorizedScopes()).thenReturn(Set.of("openid"));
		when(nonOrgCtx.getRegisteredClient()).thenReturn(client);
		when(nonOrgCtx.getClaims()).thenReturn(nonOrgClaims);
		customizer.customize(nonOrgCtx);
		assertThat(nonOrgClaims.build().getClaims()).doesNotContainKeys("org_id", "org_name", "org_roles");

		// Org user token: emits org_id, org_name, org_roles separate from realm roles
		OrganizationGrantContext.set(new OrganizationGrantContext.ResolvedOrganizationGrant(
				orgId, ORG_PUBLIC_ID, "acme-org", List.of("org-admin", "billing")));
		JwtClaimsSet.Builder userAccessClaims = JwtClaimsSet.builder();
		JwtEncodingContext userAccessCtx = mock(JwtEncodingContext.class);
		when(userAccessCtx.getTokenType()).thenReturn(OAuth2TokenType.ACCESS_TOKEN);
		when(userAccessCtx.getAuthorizationGrantType()).thenReturn(AuthorizationGrantType.AUTHORIZATION_CODE);
		when(userAccessCtx.getPrincipal()).thenReturn(principal);
		when(userAccessCtx.getAuthorizedScopes()).thenReturn(Set.of("openid"));
		when(userAccessCtx.getRegisteredClient()).thenReturn(client);
		when(userAccessCtx.getClaims()).thenReturn(userAccessClaims);
		customizer.customize(userAccessCtx);
		var builtAccess = userAccessClaims.build();
		assertThat(builtAccess.getClaimAsStringList("roles")).containsExactly("realm-member");
		assertThat(builtAccess.getClaimAsString("org_id")).isEqualTo(ORG_PUBLIC_ID);
		assertThat(builtAccess.getClaimAsString("org_name")).isEqualTo("acme-org");
		assertThat(builtAccess.getClaimAsStringList("org_roles")).containsExactly("org-admin", "billing");

		// Org ID token: emits org_id, org_name, org_roles
		JwtClaimsSet.Builder idClaims = JwtClaimsSet.builder();
		JwtEncodingContext idCtx = mock(JwtEncodingContext.class);
		when(idCtx.getTokenType()).thenReturn(new OAuth2TokenType(OidcParameterNames.ID_TOKEN));
		when(idCtx.getAuthorizationGrantType()).thenReturn(AuthorizationGrantType.AUTHORIZATION_CODE);
		when(idCtx.getPrincipal()).thenReturn(principal);
		when(idCtx.getAuthorizedScopes()).thenReturn(Set.of("openid"));
		when(idCtx.getRegisteredClient()).thenReturn(client);
		when(idCtx.getClaims()).thenReturn(idClaims);
		customizer.customize(idCtx);
		assertThat(idClaims.build().getClaimAsString("org_id")).isEqualTo(ORG_PUBLIC_ID);
		assertThat(idClaims.build().getClaimAsStringList("org_roles")).containsExactly("org-admin", "billing");

		// Org M2M token: emits org_id and org_name, NO org_roles
		JwtClaimsSet.Builder m2mClaims = JwtClaimsSet.builder();
		JwtEncodingContext m2mCtx = mock(JwtEncodingContext.class);
		when(m2mCtx.getTokenType()).thenReturn(OAuth2TokenType.ACCESS_TOKEN);
		when(m2mCtx.getAuthorizationGrantType()).thenReturn(AuthorizationGrantType.CLIENT_CREDENTIALS);
		when(m2mCtx.getRegisteredClient()).thenReturn(client);
		when(m2mCtx.getClaims()).thenReturn(m2mClaims);
		customizer.customize(m2mCtx);
		var builtM2m = m2mClaims.build();
		assertThat(builtM2m.getClaimAsString("org_id")).isEqualTo(ORG_PUBLIC_ID);
		assertThat(builtM2m.getClaimAsString("org_name")).isEqualTo("acme-org");
		assertThat(builtM2m.getClaims()).doesNotContainKey("org_roles");
	}

	@Test
	void loginCompletionServiceDeniesNonMemberAndAudits() {
		OrganizationAuthContextService authContextService = mock(OrganizationAuthContextService.class);
		AuditLogService auditLogService = mock(AuditLogService.class);
		RealmService realmService = mock(RealmService.class);
		UserService userService = mock(UserService.class);
		GroupService groupService = mock(GroupService.class);
		UserSessionService userSessionService = mock(UserSessionService.class);
		TotpMfaService totpMfaService = mock(TotpMfaService.class);
		RealmForwardAuthService forwardAuthService = mock(RealmForwardAuthService.class);
		RequestCache requestCache = mock(RequestCache.class);

		LoginCompletionService service = new LoginCompletionService(
				realmService, userService, groupService, userSessionService,
				totpMfaService, null, forwardAuthService,
				new HttpSessionSecurityContextRepository(), requestCache,
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
				authContextService, auditLogService
		);

		Realm realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		User user = new User(UUID.randomUUID(), realm.id(), "bob", "bob@acme.test",
				"Bob", "Jones", true, true, 0, null, FIXED_NOW, FIXED_NOW);
		Organization org = new Organization(UUID.randomUUID(), ORG_PUBLIC_ID, realm.id(), "acme-org", "Acme Org",
				null, null, null, ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW);
		ResolvedOrganizationAuthContext orgCtx = ResolvedOrganizationAuthContext.resolved(org, null, "biz-app", false);

		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/realms/acme/login");
		MockHttpServletResponse response = new MockHttpServletResponse();
		when(authContextService.resolve(realm, request)).thenReturn(orgCtx);
		when(authContextService.isMemberAllowed(realm, orgCtx, user.id())).thenReturn(false);

		LoginCompletionResult result = service.completeUserLogin(realm, user, false, true, request, response);
		assertThat(result.status()).isEqualTo(LoginCompletionResult.Status.DENIED);
		assertThat(result.isDenied()).isTrue();
		assertThat(result.authentication()).isNull();
		assertThat(result.targetUrl()).isEqualTo("/realms/acme/login?error=organization");
		verify(authContextService).clearPendingContext(request);
		verify(auditLogService).record(
				eq(realm.id()), eq(user.id()), eq("bob"), eq(AuditAction.LOGIN_FAILURE),
				eq("ORGANIZATION"), eq(ORG_PUBLIC_ID), any(), any(), contains("organization_access_denied"));
		verify(userSessionService, never()).recordSession(any(), any(), any(), any(), any());
	}

	@Test
	void clientConnectionLoginFilterFailsClosedWhenOrgHasZeroConnections() throws Exception {
		ClientConnectionService clientConnectionService = mock(ClientConnectionService.class);
		AuditLogService auditLogService = mock(AuditLogService.class);
		SecurityEventRecorder securityEventRecorder = mock(SecurityEventRecorder.class);
		OrganizationAuthContextService authContextService = mock(OrganizationAuthContextService.class);
		OrganizationLookup lookup = mock(OrganizationLookup.class);
		ClientConnectionLoginFilter filter = new ClientConnectionLoginFilter(
				clientConnectionService, auditLogService, securityEventRecorder, authContextService, lookup);

		Realm realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		Organization org = new Organization(UUID.randomUUID(), ORG_PUBLIC_ID, realm.id(), "acme-org", "Acme Org",
				null, null, null, ThirdPartyAccessPolicy.BLOCK, false, FIXED_NOW, FIXED_NOW);
		OAuth2Client client = createClient(realm.id(), "biz-app", ClientLoginExperience.BUSINESS_USERS);
		EffectiveClientConnections base = new EffectiveClientConnections(client.id(), "biz-app", true, true, List.of());
		EffectiveClientConnections none = new EffectiveClientConnections(client.id(), "biz-app", false, false, List.of());

		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/realms/acme/login");
		request.getSession(true).setAttribute("SPRING_SECURITY_SAVED_REQUEST",
				savedAuthorizeRequest("/realms/acme/oauth2/authorize", "biz-app", "acme-org"));
		MockHttpServletResponse response = new MockHttpServletResponse();
		FilterChain chain = mock(FilterChain.class);

		when(authContextService.resolveForClient(realm, request, "biz-app"))
				.thenReturn(ResolvedOrganizationAuthContext.resolved(org, client, "biz-app", true));
		when(clientConnectionService.resolveEffectivePolicy(realm, "biz-app")).thenReturn(base);
		when(lookup.intersectOrganizationConnections(realm, org.id(), base)).thenReturn(none);

		RealmContext.callWith(realm, () -> {
			filter.doFilter(request, response, chain);
			return null;
		});

		assertThat(response.getRedirectedUrl()).isEqualTo("/realms/acme/login?error=connection_disabled");
		verify(chain, never()).doFilter(any(), any());
	}

	private static OAuth2Client createClient(UUID realmId, String clientId, ClientLoginExperience experience) {
		return new OAuth2Client(
				UUID.randomUUID(), realmId, clientId, null, clientId,
				List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"),
				List.of("https://app.test/cb"),
				List.of(),
				List.of("openid"),
				true, false, false, 900, 3600, true,
				null, true, null, List.of(), null, null, null, null, null,
				null, null, null, null, experience, false, false, FIXED_NOW, FIXED_NOW
		);
	}

	private static SavedRequest savedAuthorizeRequest(String path, String clientId, String org) {
		SavedRequest saved = mock(SavedRequest.class);
		String url = org != null
				? "http://localhost" + path + "?client_id=" + clientId + "&organization=" + org
				: "http://localhost" + path + "?client_id=" + clientId;
		when(saved.getRedirectUrl()).thenReturn(url);
		when(saved.getParameterValues("client_id")).thenReturn(new String[] { clientId });
		if (org != null) {
			when(saved.getParameterValues("organization")).thenReturn(new String[] { org });
		}
		return saved;
	}

}
