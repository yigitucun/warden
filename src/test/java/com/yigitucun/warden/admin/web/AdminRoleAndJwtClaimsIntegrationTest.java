package com.yigitucun.warden.admin.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;

import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminRoleAndJwtClaimsIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://app.acme.test/callback";
	private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private Role masterAdminRole;
	private User alice;
	private Role globexRole;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		masterAdminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User masterAdmin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), masterAdmin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), masterAdmin.id(), masterAdminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);

		globexRole = roleService.create(globexRealm.id(), "globex-only", "Globex exclusive");
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM oauth2_authorization_consents").update();
		jwkKeyRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				roleService.findAllByRealm(realm.id())
						.forEach(role -> roleService.delete(realm.id(), role.id()));
				clientService.findAllByRealm(realm.id())
						.forEach(client -> clientService.delete(realm.id(), client.id()));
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
		jdbcClient.sql("DELETE FROM roles").update();
	}

	@Test
	void adminRolesCrudMasterProtectionAndUserRoleAssignmentWithCrossRealmIsolation() throws Exception {
		Cookie adminCookie = login("master", "admin");

		// Empty state in acme realm
		mockMvc.perform(get("/admin/realms/acme/roles").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("No roles yet")))
				.andExpect(content().string(not(containsString("globex-only"))));

		// Create role via htmx
		mockMvc.perform(post("/admin/realms/acme/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "editor")
						.param("description", "Content editor"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", "/admin/realms/acme/roles"));

		// Duplicate -> 409
		mockMvc.perform(post("/admin/realms/acme/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "editor"))
				.andExpect(status().isConflict());

		// Invalid -> 422
		mockMvc.perform(post("/admin/realms/acme/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "bad role!"))
				.andExpect(status().isUnprocessableContent());

		Role editor = roleService.findByName(acmeRealm.id(), "editor").orElseThrow();

		// Assign role to user via htmx on user detail
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleId", editor.id().toString()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"user-roles-section\"")))
				.andExpect(content().string(containsString("editor")));
		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), alice.id())).containsExactly("editor");

		// Cross-realm role assignment -> 404
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleId", globexRole.id().toString()))
				.andExpect(status().isNotFound());

		// Remove role from user via htmx
		mockMvc.perform(delete("/admin/realms/acme/users/" + alice.id() + "/roles/" + editor.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("No roles assigned to this user.")));
		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), alice.id())).isEmpty();

		// Cross-realm role delete -> 404
		mockMvc.perform(delete("/admin/realms/acme/roles/" + globexRole.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isNotFound());

		// Protected master ADMIN role cannot be deleted -> 409
		mockMvc.perform(delete("/admin/realms/master/roles/" + masterAdminRole.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("cannot be deleted")));

		// Delete acme role
		mockMvc.perform(delete("/admin/realms/acme/roles/" + editor.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("No roles yet")));
		assertThat(roleService.findById(acmeRealm.id(), editor.id())).isEmpty();
	}

	@Test
	void issuedAccessTokenAndIdTokenIncludeRealmScopedRolesClaim() throws Exception {
		Role editor = roleService.create(acmeRealm.id(), "editor", "Content editor");
		Role reviewer = roleService.create(acmeRealm.id(), "reviewer", "Content reviewer");
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), editor.id());
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), reviewer.id());

		clientService.create(acmeRealm.id(), "acme-spa", new OAuth2ClientSettings(
				"Acme SPA",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of(REDIRECT_URI),
				List.of(),
				List.of("openid", "profile"),
				true,
				false,
				900,
				86400
		));

		Cookie aliceCookie = login("acme", "alice");
		String codeVerifier = "warden-pkce-verifier-value-with-sufficient-entropy-1234567890";
		String codeChallenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(MessageDigest.getInstance("SHA-256")
						.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII)));

		MvcResult authorizeResult = mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceCookie)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-spa")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile")
						.queryParam("state", "xyz-123")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String location = authorizeResult.getResponse().getHeader("Location");
		assertThat(location).startsWith(REDIRECT_URI);
		String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();

		MvcResult tokenResult = mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("client_id", "acme-spa")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", codeVerifier))
				.andExpect(status().isOk())
				.andReturn();

		JsonNode tokenJson = OBJECT_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
		SignedJWT accessToken = SignedJWT.parse(tokenJson.get("access_token").asString());
		SignedJWT idToken = SignedJWT.parse(tokenJson.get("id_token").asString());

		assertThat(accessToken.getJWTClaimsSet().getStringListClaim("roles"))
				.containsExactly("editor", "reviewer")
				.doesNotContain("globex-only");
		assertThat(idToken.getJWTClaimsSet().getStringListClaim("roles"))
				.containsExactly("editor", "reviewer")
				.doesNotContain("globex-only");
	}

	private Cookie login(String realmName, String username) throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
