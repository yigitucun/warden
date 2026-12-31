package com.yigitucun.warden.scim.application;

import java.util.List;

import com.yigitucun.warden.scim.domain.ScimErrorType;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimGroupPatchAction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ScimGroupPatchParserTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	@Test
	void parsesAddMembersArraySingleObjectAndPathLessVariants() {
		JsonNode payload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "Add", "path": "members", "value": [{ "value": "u-1" }, { "value": "u-2", "type": "User" }] },
				    { "op": "ADD", "path": "members", "value": { "value": "u-3" } },
				    { "op": "add", "value": { "members": [{ "value": "u-4" }] } }
				  ]
				}
				""");

		List<ScimGroupPatchAction> actions = ScimGroupPatchParser.parse(payload);

		assertThat(actions).containsExactly(
				new ScimGroupPatchAction.AddMembers(List.of("u-1", "u-2")),
				new ScimGroupPatchAction.AddMembers(List.of("u-3")),
				new ScimGroupPatchAction.AddMembers(List.of("u-4"))
		);
	}

	@Test
	void parsesAllThreeRemoveMemberDialects() {
		JsonNode payload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "remove", "path": "members[value eq \\"u-1\\"]" },
				    { "op": "Remove", "path": "members[VALUE EQ 'u-2']" },
				    { "op": "REMOVE", "path": "members[value eq \\"u-3\\" or value eq 'u-4']" },
				    { "op": "remove", "path": "members[type eq \\"User\\" and value eq \\"u-5\\"]" },
				    { "op": "remove", "path": "members[type eq \\"Group\\" and value eq \\"g-ignored\\"]" },
				    { "op": "remove", "path": "members", "value": [{ "value": "u-6" }, { "value": "u-7" }] },
				    { "op": "remove", "path": "members", "value": { "value": "u-8" } },
				    { "op": "remove", "path": "members" }
				  ]
				}
				""");

		List<ScimGroupPatchAction> actions = ScimGroupPatchParser.parse(payload);

		assertThat(actions).containsExactly(
				new ScimGroupPatchAction.RemoveMembers(List.of("u-1")),
				new ScimGroupPatchAction.RemoveMembers(List.of("u-2")),
				new ScimGroupPatchAction.RemoveMembers(List.of("u-3", "u-4")),
				new ScimGroupPatchAction.RemoveMembers(List.of("u-5")),
				new ScimGroupPatchAction.RemoveMembers(List.of("u-6", "u-7")),
				new ScimGroupPatchAction.RemoveMembers(List.of("u-8")),
				new ScimGroupPatchAction.ClearMembers()
		);
	}

	@Test
	void parsesReplaceMembersAndDisplayNameExternalIdExplicitAndPathLess() {
		JsonNode payload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    {
				      "op": "Replace",
				      "value": {
				        "displayName": "Platform Engineering",
				        "externalId": "okta-grp-01"
				      }
				    },
				    {
				      "op": "replace",
				      "path": "urn:ietf:params:scim:schemas:core:2.0:Group:displayName",
				      "value": "Core Platform"
				    },
				    {
				      "op": "replace",
				      "path": "members",
				      "value": [{ "value": "u-1" }, { "value": "u-2" }]
				    },
				    {
				      "op": "remove",
				      "path": "externalId"
				    }
				  ]
				}
				""");

		List<ScimGroupPatchAction> actions = ScimGroupPatchParser.parse(payload);

		assertThat(actions).containsExactly(
				new ScimGroupPatchAction.SetDisplayName("Platform Engineering"),
				new ScimGroupPatchAction.SetExternalId("okta-grp-01"),
				new ScimGroupPatchAction.SetDisplayName("Core Platform"),
				new ScimGroupPatchAction.ReplaceMembers(List.of("u-1", "u-2")),
				new ScimGroupPatchAction.SetExternalId(null)
		);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"members[]",
			"members[value eq \"u-1\"",
			"members[value eq \"\"]",
			"members[value eq u-1]",
			"members[value co \"u-1\"]",
			"members[display eq \"Alice\"]",
			"members[type eq \"User\"]",
			"members[value eq \"u-1\"].value",
			"members[value eq \"u-1\"] extra",
			"unknownField",
			"displayName[value eq \"foo\"]"
	})
	void rejectsMalformedAndUnknownRemovePathsWithInvalidPath(String badPath) {
		JsonNode payload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "remove", "path": %s }
				  ]
				}
				""".formatted(JSON_MAPPER.writeValueAsString(badPath)));

		assertThatThrownBy(() -> ScimGroupPatchParser.parse(payload))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_PATH);
				});
	}

	@Test
	void rejectsMissingTargetOnRemoveImmutableAttributesAndInvalidValues() {
		JsonNode removeNoPath = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [{ "op": "remove" }]
				}
				""");
		assertThatThrownBy(() -> ScimGroupPatchParser.parse(removeNoPath))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.NO_TARGET);
				});

		JsonNode immutableId = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [{ "op": "replace", "path": "id", "value": "x" }]
				}
				""");
		assertThatThrownBy(() -> ScimGroupPatchParser.parse(immutableId))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.MUTABILITY);
				});

		JsonNode removeDisplayName = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [{ "op": "remove", "path": "displayName" }]
				}
				""");
		assertThatThrownBy(() -> ScimGroupPatchParser.parse(removeDisplayName))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_VALUE);
				});

		JsonNode nestedGroupMember = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "add", "path": "members", "value": [{ "value": "g-1", "type": "Group" }] }
				  ]
				}
				""");
		assertThatThrownBy(() -> ScimGroupPatchParser.parse(nestedGroupMember))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_VALUE);
				});

		JsonNode addWithFilterPath = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "add", "path": "members[value eq \\"u-1\\"]", "value": [{ "value": "u-1" }] }
				  ]
				}
				""");
		assertThatThrownBy(() -> ScimGroupPatchParser.parse(addWithFilterPath))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_PATH);
				});
	}

}
