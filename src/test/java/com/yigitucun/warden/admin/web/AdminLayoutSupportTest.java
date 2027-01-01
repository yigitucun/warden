package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.IntStream;

import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.RealmSearchSummary;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AdminLayoutSupportTest {

	private final RealmService realmService = mock(RealmService.class);
	private final AdminLayoutSupport layoutSupport = new AdminLayoutSupport(realmService);

	private final Realm masterRealm = realm(UUID.randomUUID(), "master", "Master");
	private final Realm acmeRealm = realm(UUID.randomUUID(), "acme", "Acme");

	private Authentication authentication;
	private DefaultCsrfToken csrfToken;
	private MockHttpServletRequest request;
	private MockHttpSession session;

	@BeforeEach
	void setUp() {
		WardenUserDetails userDetails = new WardenUserDetails(
				masterRealm.id(),
				UUID.randomUUID(),
				"admin",
				"hash",
				true,
				List.of("ADMIN")
		);
		this.authentication = new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
		this.csrfToken = new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "token");
		this.session = new MockHttpSession();
		this.request = new MockHttpServletRequest();
		this.request.setSession(this.session);
		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(this.request));
	}

	@AfterEach
	void tearDown() {
		RequestContextHolder.resetRequestAttributes();
	}

	@Test
	void storesExplicitRealmInSessionAndReusesItOnGlobalPages() {
		when(realmService.findById(masterRealm.id())).thenReturn(Optional.of(masterRealm));
		when(realmService.findByName("acme")).thenReturn(Optional.of(acmeRealm));
		when(realmService.search(null, AdminLayoutSupport.REALM_SWITCHER_LIMIT + 1))
				.thenReturn(List.of(RealmSearchSummary.from(acmeRealm), RealmSearchSummary.from(masterRealm)));

		AdminLayoutModel selected = layoutSupport.createLayout("overview", "acme", authentication, csrfToken);
		assertThat(selected.activeRealm().name()).isEqualTo("acme");
		assertThat(selected.hasMoreRealms()).isFalse();
		assertThat(session.getAttribute(AdminLayoutSupport.ACTIVE_REALM_SESSION_ATTRIBUTE)).isEqualTo("acme");

		AdminLayoutModel global = layoutSupport.createLayout("realms", null, authentication, csrfToken);
		assertThat(global.activeRealm().name()).isEqualTo("acme");
		verify(realmService, never()).findAll();
	}

	@Test
	void fallsBackToMasterAndClearsAttributeWhenStoredRealmNoLongerExists() {
		session.setAttribute(AdminLayoutSupport.ACTIVE_REALM_SESSION_ATTRIBUTE, "deleted-realm");
		when(realmService.findById(masterRealm.id())).thenReturn(Optional.of(masterRealm));
		when(realmService.findByName("deleted-realm")).thenReturn(Optional.empty());
		when(realmService.search(null, AdminLayoutSupport.REALM_SWITCHER_LIMIT + 1))
				.thenReturn(List.of(RealmSearchSummary.from(masterRealm)));

		AdminLayoutModel global = layoutSupport.createLayout("realms", null, authentication, csrfToken);
		assertThat(global.activeRealm().name()).isEqualTo("master");
		assertThat(session.getAttribute(AdminLayoutSupport.ACTIVE_REALM_SESSION_ATTRIBUTE)).isNull();
	}

	@Test
	void boundsSwitcherRealmsAndAlwaysIncludesActiveRealm() {
		List<RealmSearchSummary> twentyOneRealms = IntStream.rangeClosed(1, 21)
				.mapToObj(i -> new RealmSearchSummary(UUID.randomUUID(), String.format("realm-%02d", i), "Realm " + i, true))
				.toList();
		Realm zetaRealm = realm(UUID.randomUUID(), "zeta-active", "Zeta Active");

		when(realmService.findById(masterRealm.id())).thenReturn(Optional.of(masterRealm));
		when(realmService.findByName("zeta-active")).thenReturn(Optional.of(zetaRealm));
		when(realmService.search(null, AdminLayoutSupport.REALM_SWITCHER_LIMIT + 1)).thenReturn(twentyOneRealms);

		AdminLayoutModel layout = layoutSupport.createLayout("overview", "zeta-active", authentication, csrfToken);
		assertThat(layout.hasMoreRealms()).isTrue();
		assertThat(layout.realms()).hasSize(AdminLayoutSupport.REALM_SWITCHER_LIMIT);
		assertThat(layout.realms().get(0).name()).isEqualTo("zeta-active");
		verify(realmService, never()).findAll();
	}

	@Test
	void mapsPermissionsAndDelegatedAdminsNavLabelKeys() {
		RealmSearchSummary acmeSummary = RealmSearchSummary.from(acmeRealm);
		AdminLayoutModel permissions = new AdminLayoutModel(
				"permissions", acmeRealm, List.of(acmeSummary), "admin", "master", "X-CSRF-TOKEN", "_csrf", "token");
		AdminLayoutModel delegatedAdmins = new AdminLayoutModel(
				"delegated-admins", acmeRealm, List.of(acmeSummary), "admin", "master", "X-CSRF-TOKEN", "_csrf", "token");
		AdminLayoutModel waitlist = new AdminLayoutModel(
				"waitlist", acmeRealm, List.of(acmeSummary), "admin", "master", "X-CSRF-TOKEN", "_csrf", "token");
		AdminLayoutModel accessRules = new AdminLayoutModel(
				"access-rules", acmeRealm, List.of(acmeSummary), "admin", "master", "X-CSRF-TOKEN", "_csrf", "token");
		AdminLayoutModel scim = new AdminLayoutModel(
				"scim", acmeRealm, List.of(acmeSummary), "admin", "master", "X-CSRF-TOKEN", "_csrf", "token");
		assertThat(permissions.activeNavLabelKey()).isEqualTo("admin.nav.permissions");
		assertThat(delegatedAdmins.activeNavLabelKey()).isEqualTo("admin.nav.delegatedAdmins");
		assertThat(waitlist.activeNavLabelKey()).isEqualTo("admin.nav.waitlist");
		assertThat(accessRules.activeNavLabelKey()).isEqualTo("admin.nav.accessRules");
		assertThat(scim.activeNavLabelKey()).isEqualTo("admin.nav.scim");
	}

	@Test
	void mapsEveryActiveNavToBalancedSidebarGroup() {
		for (String nav : List.of("users", "organizations", "groups", "roles", "permissions", "invitations", "waitlist", "scim")) {
			assertThat(layoutForNav(nav).activeSidebarGroup()).as(nav).isEqualTo("directory");
		}
		for (String nav : List.of("clients", "apis", "identity-providers", "forward-auth")) {
			assertThat(layoutForNav(nav).activeSidebarGroup()).as(nav).isEqualTo("applications");
		}
		for (String nav : List.of("mfa", "attack-protection", "access-rules", "keys", "sessions")) {
			assertThat(layoutForNav(nav).activeSidebarGroup()).as(nav).isEqualTo("security");
		}
		for (String nav : List.of("security-center", "audit-logs", "webhooks")) {
			assertThat(layoutForNav(nav).activeSidebarGroup()).as(nav).isEqualTo("monitoring");
		}
		for (String nav : List.of("realm-settings", "email", "email-templates", "branding", "delegated-admins")) {
			assertThat(layoutForNav(nav).activeSidebarGroup()).as(nav).isEqualTo("configuration");
		}
		for (String nav : List.of("overview", "realms")) {
			assertThat(layoutForNav(nav).activeSidebarGroup()).as(nav).isEmpty();
		}
	}

	private AdminLayoutModel layoutForNav(String activeNav) {
		return new AdminLayoutModel(
				activeNav, acmeRealm, List.of(RealmSearchSummary.from(acmeRealm)), "admin", "master", "X-CSRF-TOKEN", "_csrf", "token");
	}

	private static Realm realm(UUID id, String name, String displayName) {
		Realm base = Realm.create(name, displayName, Instant.now());
		return new Realm(
				id,
				base.name(),
				base.displayName(),
				true,
				base.passwordMinLength(),
				base.passwordRequireUppercase(),
				base.passwordRequireLowercase(),
				base.passwordRequireDigit(),
				base.passwordRequireSpecial(),
				base.bruteForceEnabled(),
				base.maxLoginFailures(),
				base.lockoutDurationSeconds(),
				base.mfaRequired(),
				base.registrationEnabled(),
				base.emailVerificationRequired(),
				base.passwordResetEnabled(),
				base.createdAt(),
				base.updatedAt()
		);
	}

}
