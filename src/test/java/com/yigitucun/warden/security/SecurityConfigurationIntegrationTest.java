package com.yigitucun.warden.security;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class SecurityConfigurationIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;

	@BeforeEach
	void setUp() {
		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void healthEndpointIsPubliclyAccessible() throws Exception {
		mockMvc.perform(get("/actuator/health"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("UP")));
	}

	@Test
	void staticCssIsPubliclyAccessible() throws Exception {
		mockMvc.perform(get("/css/main.css"))
				.andExpect(status().isOk());
	}

	@Test
	void loginPageRendersForActiveRealmAndRejectsUnknownRealm() throws Exception {
		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Corp")))
				.andExpect(content().string(containsString("action=\"/realms/acme/login\"")));

		mockMvc.perform(get("/realms/unknown/login"))
				.andExpect(status().isNotFound());
	}

	@Test
	void unauthenticatedHtmlRequestToMasterLoginReturnsOkWithoutRedirectLoop() throws Exception {
		if (realmService.findByName(Realm.MASTER_NAME).isEmpty()) {
			realmService.create(Realm.MASTER_NAME, "Master");
		}

		mockMvc.perform(get("/realms/master/login").accept(MediaType.TEXT_HTML))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Master")))
				.andExpect(content().string(containsString("action=\"/realms/master/login\"")));
	}

	@Test
	void unauthenticatedRequestRedirectsToRealmLogin() throws Exception {
		mockMvc.perform(get("/realms/acme/protected"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login"));
	}

	@Test
	void successfulLoginAuthenticatesUserAndProtectsAgainstSessionFixation() throws Exception {
		MvcResult loginPageResult = mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andReturn();

		Cookie preLoginCookie = loginPageResult.getResponse().getCookie("SESSION");
		assertThat(preLoginCookie).isNotNull();

		MvcResult loginResult = mockMvc.perform(post("/realms/acme/login")
						.cookie(preLoginCookie)
						.with(csrf())
						.param("username", "alice")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andExpect(authenticated().withAuthentication(authentication -> {
					assertThat(authentication.getPrincipal()).isInstanceOf(WardenUserDetails.class);
					WardenUserDetails principal = (WardenUserDetails) authentication.getPrincipal();
					assertThat(principal.getRealmId()).isEqualTo(acmeRealm.id());
					assertThat(principal.getUserId()).isEqualTo(alice.id());
					assertThat(principal.getUsername()).isEqualTo("alice");
					assertThat(principal.getPassword()).isNull();
				}))
				.andReturn();

		Cookie postLoginCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(postLoginCookie).isNotNull();
		assertThat(postLoginCookie.getValue()).isNotEqualTo(preLoginCookie.getValue());

		mockMvc.perform(get("/").cookie(postLoginCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin"));
	}

	@Test
	void wrongPasswordIsRejected() throws Exception {
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", "wrong-password-123"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());
	}

	@Test
	void disabledUserIsRejected() throws Exception {
		userService.setEnabled(acmeRealm.id(), alice.id(), false);

		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());
	}

	@Test
	void crossRealmLoginIsRejected() throws Exception {
		mockMvc.perform(post("/realms/globex/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/globex/login?error"))
				.andExpect(unauthenticated());
	}

	@Test
	void loginWithoutCsrfTokenIsRejected() throws Exception {
		mockMvc.perform(post("/realms/acme/login")
						.param("username", "alice")
						.param("password", VALID_PASSWORD))
				.andExpect(status().isForbidden())
				.andExpect(unauthenticated());
	}

	@Test
	void logoutClearsSessionAndRedirectsToRealmLogin() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();

		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();

		mockMvc.perform(post("/realms/acme/logout")
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?logout"))
				.andExpect(unauthenticated());

		mockMvc.perform(get("/").cookie(sessionCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
	}

}
