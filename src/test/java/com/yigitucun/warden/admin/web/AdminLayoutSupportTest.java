package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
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
		when(realmService.findAll()).thenReturn(List.of(masterRealm, acmeRealm));

		AdminLayoutModel selected = layoutSupport.createLayout("overview", "acme", authentication, csrfToken);
		assertThat(selected.activeRealm().name()).isEqualTo("acme");
		assertThat(session.getAttribute(AdminLayoutSupport.ACTIVE_REALM_SESSION_ATTRIBUTE)).isEqualTo("acme");

		AdminLayoutModel global = layoutSupport.createLayout("realms", null, authentication, csrfToken);
		assertThat(global.activeRealm().name()).isEqualTo("acme");
	}

	@Test
	void fallsBackToMasterAndClearsAttributeWhenStoredRealmNoLongerExists() {
		session.setAttribute(AdminLayoutSupport.ACTIVE_REALM_SESSION_ATTRIBUTE, "deleted-realm");
		when(realmService.findAll()).thenReturn(List.of(masterRealm));

		AdminLayoutModel global = layoutSupport.createLayout("realms", null, authentication, csrfToken);
		assertThat(global.activeRealm().name()).isEqualTo("master");
		assertThat(session.getAttribute(AdminLayoutSupport.ACTIVE_REALM_SESSION_ATTRIBUTE)).isNull();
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
