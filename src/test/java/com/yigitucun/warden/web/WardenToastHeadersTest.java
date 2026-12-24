package com.yigitucun.warden.web;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class WardenToastHeadersTest {

	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Test
	void writesEscapedJsonPayloadForSuccessToast() throws Exception {
		MockHttpServletResponse response = new MockHttpServletResponse();

		WardenToastHeaders.addSuccess(response, "Saved \"Acme\" <script>alert(1)</script> \\ ok");

		String header = response.getHeader(WardenToastHeaders.HX_TRIGGER_HEADER);
		assertThat(header).isNotBlank();
		JsonNode root = this.jsonMapper.readTree(header);
		JsonNode toast = root.get(WardenToastHeaders.TOAST_EVENT_NAME);
		assertThat(toast).isNotNull();
		assertThat(toast.get("category").asString()).isEqualTo("success");
		assertThat(toast.get("title").asString()).isEqualTo("Saved \"Acme\" <script>alert(1)</script> \\ ok");
		assertThat(toast.has("description")).isFalse();
	}

	@Test
	void mergesWithExistingJsonTriggerHeaderWithoutClobbering() throws Exception {
		MockHttpServletResponse response = new MockHttpServletResponse();
		response.setHeader(WardenToastHeaders.HX_TRIGGER_HEADER, "{\"refreshCounts\":{\"count\":3}}");

		WardenToastHeaders.addSuccess(response, "Assigned 2 roles.", "Group updated");

		JsonNode root = this.jsonMapper.readTree(response.getHeader(WardenToastHeaders.HX_TRIGGER_HEADER));
		assertThat(root.path("refreshCounts").path("count").asInt()).isEqualTo(3);
		assertThat(root.path(WardenToastHeaders.TOAST_EVENT_NAME).path("category").asString()).isEqualTo("success");
		assertThat(root.path(WardenToastHeaders.TOAST_EVENT_NAME).path("title").asString()).isEqualTo("Assigned 2 roles.");
		assertThat(root.path(WardenToastHeaders.TOAST_EVENT_NAME).path("description").asString()).isEqualTo("Group updated");
	}

	@Test
	void mergesWithExistingCommaSeparatedTriggerHeader() throws Exception {
		String merged = WardenToastHeaders.mergeTriggerHeader(
				"closeModal, refreshTable",
				"info",
				"Updated",
				null
		);

		JsonNode root = this.jsonMapper.readTree(merged);
		assertThat(root.has("closeModal")).isTrue();
		assertThat(root.has("refreshTable")).isTrue();
		assertThat(root.path(WardenToastHeaders.TOAST_EVENT_NAME).path("category").asString()).isEqualTo("info");
		assertThat(root.path(WardenToastHeaders.TOAST_EVENT_NAME).path("title").asString()).isEqualTo("Updated");
	}

	@Test
	void ignoresBlankTitle() {
		MockHttpServletResponse response = new MockHttpServletResponse();

		WardenToastHeaders.addSuccess(response, "   ");

		assertThat(response.getHeader(WardenToastHeaders.HX_TRIGGER_HEADER)).isNull();
	}

}
