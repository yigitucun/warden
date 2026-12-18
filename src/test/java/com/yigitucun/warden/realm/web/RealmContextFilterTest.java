package com.yigitucun.warden.realm.web;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RealmContextFilterTest extends AbstractIntegrationTest {

	@Autowired
	private RealmContextFilter realmContextFilter;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmRepository realmRepository;

	private MockMvc mockMvc;

	@BeforeEach
	void setUp() {
		mockMvc = MockMvcBuilders.standaloneSetup(new ProbeController())
				.addFilters(realmContextFilter)
				.build();
	}

	@AfterEach
	void tearDown() {
		realmRepository.deleteAll();
	}

	@Test
	void bindsActiveRealmToScopedValueDuringRequest() throws Exception {
		realmService.create("acme", "Acme Corp");

		mockMvc.perform(get("/realms/acme/ping"))
				.andExpect(status().isOk())
				.andExpect(content().string("acme"));

		assertThat(RealmContext.isBound()).isFalse();
	}

	@Test
	void returnsNotFoundForUnknownRealm() throws Exception {
		mockMvc.perform(get("/realms/unknown/ping"))
				.andExpect(status().isNotFound());
	}

	@Test
	void returnsNotFoundForDisabledRealm() throws Exception {
		Realm realm = realmService.create("inactive", "Inactive");
		realmService.setEnabled(realm.id(), false);

		mockMvc.perform(get("/realms/inactive/ping"))
				.andExpect(status().isNotFound());
	}

	@Test
	void returnsNotFoundForEmptyRealmSlug() throws Exception {
		mockMvc.perform(get("/realms/"))
				.andExpect(status().isNotFound());
	}

	@Test
	void doesNotBindRealmForNonRealmPaths() throws Exception {
		mockMvc.perform(get("/public/ping"))
				.andExpect(status().isOk())
				.andExpect(content().string("false"));
	}

	@RestController
	static class ProbeController {

		@GetMapping("/realms/{realm}/ping")
		String realmPing() {
			return RealmContext.current().name();
		}

		@GetMapping("/public/ping")
		String publicPing() {
			return String.valueOf(RealmContext.isBound());
		}

	}

}
