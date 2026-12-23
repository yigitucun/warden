package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Collections;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.springframework.security.core.GrantedAuthority;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.node.MissingNode;

public class WardenUserDetailsDeserializer extends ValueDeserializer<WardenUserDetails> {

	private static final TypeReference<List<GrantedAuthority>> GRANTED_AUTHORITY_LIST = new TypeReference<>() {
	};

	@Override
	public WardenUserDetails deserialize(JsonParser parser, DeserializationContext context) throws JacksonException {
		JsonNode root = context.readTree(parser);
		UUID realmId = UUID.fromString(readNode(root, "realmId").asString());
		UUID userId = UUID.fromString(readNode(root, "userId").asString());
		String username = readNode(root, "username").asString();
		boolean enabled = readNode(root, "enabled").asBoolean();
		JsonNode accountNonLockedNode = readNode(root, "accountNonLocked");
		boolean accountNonLocked = accountNonLockedNode.isMissingNode() || accountNonLockedNode.isNull()
				|| accountNonLockedNode.asBoolean();
		JsonNode emailVerificationPendingNode = readNode(root, "emailVerificationPending");
		boolean emailVerificationPending = !emailVerificationPendingNode.isMissingNode()
				&& !emailVerificationPendingNode.isNull()
				&& emailVerificationPendingNode.asBoolean();

		JsonNode authoritiesNode = readNode(root, "authorities");
		List<String> roles = Collections.emptyList();
		if (!authoritiesNode.isMissingNode() && !authoritiesNode.isNull()) {
			List<GrantedAuthority> authorities = context.readTreeAsValue(
					authoritiesNode,
					context.getTypeFactory().constructType(GRANTED_AUTHORITY_LIST)
			);
			if (authorities != null) {
				roles = authorities.stream()
						.map(GrantedAuthority::getAuthority)
						.toList();
			}
		}

		return new WardenUserDetails(
				realmId, userId, username, null, enabled, accountNonLocked, emailVerificationPending, roles);
	}

	private static JsonNode readNode(JsonNode root, String fieldName) {
		return root.has(fieldName) ? root.get(fieldName) : MissingNode.getInstance();
	}

}
