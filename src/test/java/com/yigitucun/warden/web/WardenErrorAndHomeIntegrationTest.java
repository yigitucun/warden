package com.yigitucun.warden.web;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.RequestDispatcher;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class WardenErrorAndHomeIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";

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
	private JdbcClient jdbcClient;

	private Realm masterRealm;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), admin.id());
		credentialService.setPassword(masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
	}

	@Test
	void rootRouteRedirectsAuthenticatedUserToAdmin() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();

		mockMvc.perform(get("/").cookie(sessionCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin"));
	}

	@Test
	void htmlErrorEndpointRendersCustomErrorPageFor404_403_And500WithoutLeakingDetails() throws Exception {
		mockMvc.perform(get("/error")
						.accept(MediaType.TEXT_HTML)
						.requestAttr(RequestDispatcher.ERROR_STATUS_CODE, 404)
						.requestAttr(RequestDispatcher.ERROR_MESSAGE, "Internal secret exception detail"))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
				.andExpect(content().string(containsString("404")))
				.andExpect(content().string(containsString("Page Not Found")))
				.andExpect(content().string(not(containsString("Your admin console is one click away."))))
				.andExpect(content().string(containsString("href=\"/admin\"")))
				.andExpect(content().string(containsString("Go to Admin Console")))
				.andExpect(content().string(not(containsString("bg-card"))))
				.andExpect(content().string(not(containsString("class=\"badge"))))
				.andExpect(content().string(not(containsString("Internal secret exception detail"))))
				.andExpect(content().string(not(containsString("Whitelabel"))));

		mockMvc.perform(get("/error")
						.accept(MediaType.TEXT_HTML)
						.requestAttr(RequestDispatcher.ERROR_STATUS_CODE, 403))
				.andExpect(status().isForbidden())
				.andExpect(content().string(containsString("403")))
				.andExpect(content().string(containsString("Access denied")));

		mockMvc.perform(get("/error")
						.accept(MediaType.TEXT_HTML)
						.requestAttr(RequestDispatcher.ERROR_STATUS_CODE, 429))
				.andExpect(status().isTooManyRequests())
				.andExpect(content().string(containsString("429")))
				.andExpect(content().string(containsString("Too many requests")));

		mockMvc.perform(get("/error")
						.accept(MediaType.TEXT_HTML)
						.requestAttr(RequestDispatcher.ERROR_STATUS_CODE, 500))
				.andExpect(status().isInternalServerError())
				.andExpect(content().string(containsString("500")))
				.andExpect(content().string(containsString("Something went wrong")));
	}

	@Test
	void jsonErrorEndpointReturnsCleanJsonWithoutLeakingDetails() throws Exception {
		mockMvc.perform(get("/error")
						.accept(MediaType.APPLICATION_JSON)
						.requestAttr(RequestDispatcher.ERROR_STATUS_CODE, 404)
						.requestAttr(RequestDispatcher.ERROR_MESSAGE, "Sensitive stack trace"))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.status").value(404))
				.andExpect(jsonPath("$.error").value("Not Found"))
				.andExpect(content().string(not(containsString("Sensitive stack trace"))));
	}

}
