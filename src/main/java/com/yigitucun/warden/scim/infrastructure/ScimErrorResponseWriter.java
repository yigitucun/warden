package com.yigitucun.warden.scim.infrastructure;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimErrorType;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

final class ScimErrorResponseWriter {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private ScimErrorResponseWriter() {
	}

	static void writeError(
			HttpServletResponse response,
			int httpStatus,
			@Nullable ScimErrorType scimType,
			String detail
	) throws IOException {
		response.setStatus(httpStatus);
		response.setContentType(ScimConstants.SCIM_MEDIA_TYPE_UTF8_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		if (httpStatus == HttpServletResponse.SC_UNAUTHORIZED) {
			response.setHeader("WWW-Authenticate", "Bearer realm=\"warden-scim\"");
		}
		ObjectNode body = JSON_MAPPER.createObjectNode();
		ArrayNode schemas = body.putArray("schemas");
		schemas.add(ScimConstants.SCHEMA_ERROR);
		body.put("status", Integer.toString(httpStatus));
		if (scimType != null) {
			body.put("scimType", scimType.wireValue());
		}
		body.put("detail", detail);
		JSON_MAPPER.writeValue(response.getWriter(), body);
	}

}
