package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminKeyControllerIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private JwkKey acmeInitialKey;
	private JwkKey globexKey;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), admin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);

		acmeInitialKey = jwkKeyService.generateKey(acmeRealm.id());
		globexKey = jwkKeyService.generateKey(globexRealm.id());
	}

	@AfterEach
	void tearDown() {
		jwkKeyRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
		roleRepository.deleteAll();
	}

	@Test
	void unauthenticatedAccessToKeysRedirectsToMasterLogin() throws Exception {
		mockMvc.perform(get("/admin/realms/acme/keys"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));
	}

	@Test
	void listKeysShowsActiveRealmKeysDiscoveryAndJwksUrlsAndNeverLeaksPrivateMaterial() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		MvcResult result = mockMvc.perform(get("/admin/realms/acme/keys").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Signing Keys - Warden Admin</title>")))
				.andExpect(content().string(containsString(acmeInitialKey.kid())))
				.andExpect(content().string(containsString("RS256")))
				.andExpect(content().string(containsString("Active")))
				.andExpect(content().string(containsString("/realms/acme/.well-known/openid-configuration")))
				.andExpect(content().string(containsString("/realms/acme/oauth2/jwks")))
				.andExpect(content().string(containsString("font-mono text-xs")))
				.andExpect(content().string(containsString("tabular-nums")))
				.andExpect(content().string(not(containsString(globexKey.kid()))))
				.andReturn();

		String html = result.getResponse().getContentAsString();
		assertNoPrivateKeyMaterial(html, acmeInitialKey);

		mockMvc.perform(get("/admin/realms/does-not-exist/keys").cookie(sessionCookie))
				.andExpect(status().isNotFound());
	}

	@Test
	void rotateAndRevokeKeysUpdateStatusesJwksAndEnforceCsrf() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(post("/admin/realms/acme/keys/rotate").cookie(sessionCookie))
				.andExpect(status().isForbidden());

		MvcResult rotateResult = mockMvc.perform(post("/admin/realms/acme/keys/rotate")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("New active signing key generated")))
				.andExpect(content().string(containsString("Active")))
				.andExpect(content().string(containsString("Passive")))
				.andReturn();

		List<JwkKey> keysAfterRotate = jwkKeyService.findAllByRealm(acmeRealm.id());
		assertThat(keysAfterRotate).hasSize(2);
		for (JwkKey key : keysAfterRotate) {
			assertNoPrivateKeyMaterial(rotateResult.getResponse().getContentAsString(), key);
		}
		assertThat(jwkKeyService.getPublicJwkSet(acmeRealm.id()).getKeys()).hasSize(2);

		MvcResult revokeResult = mockMvc.perform(
						post("/admin/realms/acme/keys/" + acmeInitialKey.id() + "/revoke")
								.cookie(sessionCookie)
								.with(csrf())
								.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("has been revoked")))
				.andExpect(content().string(containsString("Revoked")))
				.andReturn();

		JwkKey revokedKey = jwkKeyService.findById(acmeRealm.id(), acmeInitialKey.id()).orElseThrow();
		assertThat(revokedKey.isRevoked()).isTrue();
		assertThat(revokedKey.active()).isFalse();
		assertNoPrivateKeyMaterial(revokeResult.getResponse().getContentAsString(), revokedKey);

		assertThat(jwkKeyService.getPublicJwkSet(acmeRealm.id()).getKeys())
				.hasSize(1)
				.noneMatch(jwk -> acmeInitialKey.kid().equals(jwk.getKeyID()));
	}

	@Test
	void rotateWithEs256AndEdDsaWorksAndRejectsUnsupportedAlgorithm() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(post("/admin/realms/acme/keys/rotate")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("algorithm", "HS256"))
				.andExpect(status().isBadRequest());

		mockMvc.perform(post("/admin/realms/acme/keys/rotate")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("algorithm", "ES256"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("ES256")));

		mockMvc.perform(post("/admin/realms/acme/keys/rotate")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("algorithm", "EdDSA"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("EdDSA")));

		mockMvc.perform(get("/admin/realms/acme/keys").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("rotate-key-dialog")))
				.andExpect(content().string(containsString("RS256")))
				.andExpect(content().string(containsString("ES256")))
				.andExpect(content().string(containsString("EdDSA")));
	}

	@Test
	void crossRealmKeyRevocationReturns404AndLeavesOtherRealmKeyIntact() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(post("/admin/realms/acme/keys/" + globexKey.id() + "/revoke")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isNotFound());

		JwkKey stillActive = jwkKeyService.findById(globexRealm.id(), globexKey.id()).orElseThrow();
		assertThat(stillActive.active()).isTrue();
		assertThat(stillActive.isRevoked()).isFalse();
	}

	private Cookie loginAsAlice() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static void assertNoPrivateKeyMaterial(String html, JwkKey key) {
		assertThat(html)
				.doesNotContain(key.encryptedPrivateJwk())
				.doesNotContain("v1:")
				.doesNotContain("v2:")
				.doesNotContain("\"d\":")
				.doesNotContain("\"p\":")
				.doesNotContain("\"q\":")
				.doesNotContain("\"dp\":")
				.doesNotContain("\"dq\":")
				.doesNotContain("\"qi\":");
	}

}
