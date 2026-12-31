package com.yigitucun.warden.scim.application;

import java.util.List;

import com.yigitucun.warden.scim.domain.ScimErrorType;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimUserPatchAction;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ScimPatchParserTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	@Test
	void parsesExplicitPathsWithCaseInsensitiveOpAndEntraStringBoolean() {
		JsonNode payload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "Replace", "path": "active", "value": "False" },
				    { "op": "REPLACE", "path": "name.givenName", "value": "Ali" },
				    { "op": "Add", "path": "name.familyName", "value": "Yilmaz" },
				    { "op": "replace", "path": "emails[type eq \\"work\\"].value", "value": "ali@acme.test" },
				    { "op": "replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:externalId", "value": "ext-99" }
				  ]
				}
				""");

		List<ScimUserPatchAction> actions = ScimPatchParser.parse(payload);

		assertThat(actions).containsExactly(
				new ScimUserPatchAction.SetActive(false),
				new ScimUserPatchAction.SetGivenName("Ali"),
				new ScimUserPatchAction.SetFamilyName("Yilmaz"),
				new ScimUserPatchAction.SetEmail("ali@acme.test"),
				new ScimUserPatchAction.SetExternalId("ext-99")
		);
	}

	@Test
	void parsesPathLessOktaNestedObjectPatchAndEntraDottedKeys() {
		JsonNode oktaPayload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    {
				      "op": "replace",
				      "value": {
				        "active": false,
				        "name": {
				          "givenName": "Ali",
				          "familyName": "Kaya"
				        },
				        "emails": [
				          { "value": "secondary@acme.test", "type": "other", "primary": false },
				          { "value": "ali@acme.test", "type": "work", "primary": true }
				        ],
				        "title": "Engineer"
				      }
				    }
				  ]
				}
				""");

		List<ScimUserPatchAction> oktaActions = ScimPatchParser.parse(oktaPayload);
		assertThat(oktaActions).containsExactly(
				new ScimUserPatchAction.SetActive(false),
				new ScimUserPatchAction.SetGivenName("Ali"),
				new ScimUserPatchAction.SetFamilyName("Kaya"),
				new ScimUserPatchAction.SetEmail("ali@acme.test")
		);

		JsonNode entraPayload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    {
				      "op": "Replace",
				      "value": {
				        "active": "True",
				        "name.givenName": "Zeynep",
				        "emails[type eq \\"work\\"].value": "zeynep@acme.test"
				      }
				    }
				  ]
				}
				""");

		List<ScimUserPatchAction> entraActions = ScimPatchParser.parse(entraPayload);
		assertThat(entraActions).containsExactly(
				new ScimUserPatchAction.SetActive(true),
				new ScimUserPatchAction.SetGivenName("Zeynep"),
				new ScimUserPatchAction.SetEmail("zeynep@acme.test")
		);
	}

	@Test
	void handlesRemoveOperationsAndIgnoresNonWorkEmailFilters() {
		JsonNode payload = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "Remove", "path": "externalId" },
				    { "op": "remove", "path": "name.familyName" },
				    { "op": "replace", "path": "emails[type eq \\"home\\"].value", "value": "home@example.test" },
				    { "op": "remove", "path": "emails[type eq \\"work\\"].value" }
				  ]
				}
				""");

		List<ScimUserPatchAction> actions = ScimPatchParser.parse(payload);
		assertThat(actions).containsExactly(
				new ScimUserPatchAction.SetExternalId(null),
				new ScimUserPatchAction.SetFamilyName(null),
				new ScimUserPatchAction.SetEmail(null)
		);
	}

	@Test
	void rejectsImmutableAttributesMissingPathOnRemoveAndInvalidPayloads() {
		JsonNode immutableId = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "replace", "path": "id", "value": "new-id" }
				  ]
				}
				""");
		assertThatThrownBy(() -> ScimPatchParser.parse(immutableId))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.MUTABILITY);
				});

		JsonNode removeWithoutPath = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "remove" }
				  ]
				}
				""");
		assertThatThrownBy(() -> ScimPatchParser.parse(removeWithoutPath))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.NO_TARGET);
				});

		JsonNode badActive = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				  "Operations": [
				    { "op": "replace", "path": "active", "value": "not-a-bool" }
				  ]
				}
				""");
		assertThatThrownBy(() -> ScimPatchParser.parse(badActive))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_VALUE);
				});

		JsonNode wrongSchema = JSON_MAPPER.readTree("""
				{
				  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
				  "Operations": [
				    { "op": "replace", "path": "active", "value": false }
				  ]
				}
				""");
		assertThatThrownBy(() -> ScimPatchParser.parse(wrongSchema))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_SYNTAX);
				});
	}

}
