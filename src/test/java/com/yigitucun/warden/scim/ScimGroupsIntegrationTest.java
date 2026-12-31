package com.yigitucun.warden.scim;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimTokenCreated;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.user.application.UserService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class ScimGroupsIntegrationTest extends AbstractIntegrationTest {

	private static final String SCIM_CONTENT_TYPE = ScimConstants.SCIM_MEDIA_TYPE_VALUE;
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private UserService userService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private ScimTokenService scimTokenService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm realmA;
	private Realm realmB;
	private ScimTokenCreated realmAToken;
	private ScimTokenCreated realmBToken;

	@BeforeEach
	void setUp() {
		realmA = realmService.create("scim-grp-acme", "SCIM Groups Acme");
		realmB = realmService.create("scim-grp-globex", "SCIM Groups Globex");
		realmAToken = scimTokenService.createToken(realmA.id(), null, "Acme SCIM Groups", null, "test-setup");
		realmBToken = scimTokenService.createToken(realmB.id(), null, "Globex SCIM Groups", null, "test-setup");
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM audit_logs").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				groupService.findAllByRealm(realm.id()).forEach(g -> groupService.delete(realm.id(), g.id()));
				userService.findAllByRealm(realm.id()).forEach(u -> userService.delete(realm.id(), u.id()));
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void discoveryExposesGroupResourceTypeAndSchema() throws Exception {
		mockMvc.perform(get("/realms/{realm}/scim/v2/ResourceTypes", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.Resources[*].id", containsInAnyOrder("User", "Group")));

		mockMvc.perform(get("/realms/{realm}/scim/v2/ResourceTypes/Group", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(jsonPath("$.id").value("Group"))
				.andExpect(jsonPath("$.name").value("Group"))
				.andExpect(jsonPath("$.endpoint").value("/Groups"))
				.andExpect(jsonPath("$.schema").value(ScimConstants.SCHEMA_CORE_GROUP))
				.andExpect(jsonPath("$.meta.resourceType").value("ResourceType"));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Schemas", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.Resources[*].id",
						containsInAnyOrder(ScimConstants.SCHEMA_CORE_USER, ScimConstants.SCHEMA_CORE_GROUP)));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Schemas/{id}", realmA.name(), ScimConstants.SCHEMA_CORE_GROUP)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(ScimConstants.SCHEMA_CORE_GROUP))
				.andExpect(jsonPath("$.name").value("Group"))
				.andExpect(jsonPath("$.attributes[*].name", containsInAnyOrder("displayName", "members")))
				.andExpect(jsonPath("$.attributes[?(@.name=='members')].subAttributes[*].name",
						containsInAnyOrder("value", "$ref", "display", "type")));
	}

	@Test
	void supportsFullGroupsLifecycleFilteringExcludedAttributesPutDiffAllPatchDialectsAndDelete() throws Exception {
		UUID aliceId = createScimUser(realmA, realmAToken, "alice@acme.test", "Alice", "Smith");
		UUID bobId = createScimUser(realmA, realmAToken, "bob@acme.test", "Bob", "Jones");
		UUID carolId = createScimUser(realmA, realmAToken, "carol@acme.test", "Carol", "Lee");

		// 1. POST /Groups with unknown member -> 400 invalidValue (group not created)
		mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "displayName": "Bad Group",
								  "members": [{ "value": "%s" }]
								}
								""".formatted(UUID.randomUUID())))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.status").value("400"))
				.andExpect(jsonPath("$.scimType").value("invalidValue"));
		assertThat(groupService.findByName(realmA.id(), "Bad Group")).isEmpty();

		// 2. POST /Groups with initial members (201 + Location + members metadata)
		MvcResult createEng = mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "externalId": "okta-grp-eng",
								  "displayName": "Platform Engineering",
								  "members": [
								    { "value": "%s" },
								    { "value": "%s" }
								  ]
								}
								""".formatted(aliceId, bobId)))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("/realms/scim-grp-acme/scim/v2/Groups/")))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_CORE_GROUP))
				.andExpect(jsonPath("$.externalId").value("okta-grp-eng"))
				.andExpect(jsonPath("$.displayName").value("Platform Engineering"))
				.andExpect(jsonPath("$.members", hasSize(2)))
				.andExpect(jsonPath("$.members[0].value").value(aliceId.toString()))
				.andExpect(jsonPath("$.members[0].display").value("Alice Smith"))
				.andExpect(jsonPath("$.members[0].$ref", endsWith("/realms/scim-grp-acme/scim/v2/Users/" + aliceId)))
				.andExpect(jsonPath("$.members[0].type").value("User"))
				.andExpect(jsonPath("$.meta.resourceType").value("Group"))
				.andReturn();
		UUID engId = UUID.fromString(
				JSON_MAPPER.readTree(createEng.getResponse().getContentAsString()).get("id").asString());

		// Second group (empty) for filtering & pagination checks
		MvcResult createSec = mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "externalId": "okta-grp-sec",
								  "displayName": "Security"
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.members", hasSize(0)))
				.andReturn();
		UUID secId = UUID.fromString(
				JSON_MAPPER.readTree(createSec.getResponse().getContentAsString()).get("id").asString());

		// 3. Duplicate displayName (case-insensitive) and duplicate externalId -> 409 uniqueness
		mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "displayName": "platform engineering"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.status").value("409"))
				.andExpect(jsonPath("$.scimType").value("uniqueness"));

		mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "externalId": "okta-grp-eng",
								  "displayName": "Different Name"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.scimType").value("uniqueness"));

		// 4. GET /Groups/{id} — normal and excludedAttributes=members
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(engId.toString()))
				.andExpect(jsonPath("$.members", hasSize(2)));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("excludedAttributes", "members"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(engId.toString()))
				.andExpect(jsonPath("$.displayName").value("Platform Engineering"))
				.andExpect(jsonPath("$.members").doesNotExist());

		// 5. GET /Groups with filters, excludedAttributes=members, and pagination
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "displayName eq \"platform engineering\""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(1))
				.andExpect(jsonPath("$.Resources[0].id").value(engId.toString()))
				.andExpect(jsonPath("$.Resources[0].members", hasSize(2)));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "members.value eq \"" + aliceId + "\""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(1))
				.andExpect(jsonPath("$.Resources[0].id").value(engId.toString()));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("excludedAttributes", "members")
						.param("startIndex", "1")
						.param("count", "1"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.startIndex").value(1))
				.andExpect(jsonPath("$.itemsPerPage").value(1))
				.andExpect(jsonPath("$.Resources", hasSize(1)))
				.andExpect(jsonPath("$.Resources[0].members").doesNotExist());

		// Invalid group filter -> 400 invalidFilter
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "userName eq \"alice\""))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.scimType").value("invalidFilter"));

		// 6. PUT /Groups/{id} — replace [alice, bob] -> [alice, carol] (exact diff: bob removed, carol added, alice untouched)
		jdbcClient.sql("DELETE FROM audit_logs").update();
		mockMvc.perform(put("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "externalId": "okta-grp-eng-v2",
								  "displayName": "Platform Engineering",
								  "members": [
								    { "value": "%s" },
								    { "value": "%s" }
								  ]
								}
								""".formatted(aliceId, carolId)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.externalId").value("okta-grp-eng-v2"))
				.andExpect(jsonPath("$.members", hasSize(2)))
				.andExpect(jsonPath("$.members[*].value", containsInAnyOrder(aliceId.toString(), carolId.toString())));

		List<AuditLog> addedAfterPut = auditLogService
				.findPageByRealm(realmA.id(), AuditAction.GROUP_MEMBER_ADDED.name(), 0, 20).items();
		List<AuditLog> removedAfterPut = auditLogService
				.findPageByRealm(realmA.id(), AuditAction.GROUP_MEMBER_REMOVED.name(), 0, 20).items();
		assertThat(addedAfterPut).hasSize(1);
		assertThat(addedAfterPut.getFirst().details()).contains(carolId.toString()).doesNotContain(aliceId.toString());
		assertThat(removedAfterPut).hasSize(1);
		assertThat(removedAfterPut.getFirst().details()).contains(bobId.toString()).doesNotContain(aliceId.toString());

		// 7. PATCH /Groups/{id} — add member (array + idempotent re-add of alice), remove via value-filter path
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "Add", "path": "members", "value": [{ "value": "%s" }, { "value": "%s" }] }
								  ]
								}
								""".formatted(aliceId, bobId)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.members", hasSize(3)));

		// Remove via Okta/Entra value-filter path (double quotes)
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "remove", "path": "members[value eq \\"%s\\"]" }
								  ]
								}
								""".formatted(carolId)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.members", hasSize(2)))
				.andExpect(jsonPath("$.members[*].value", containsInAnyOrder(aliceId.toString(), bobId.toString())));

		// Remove via Entra ID value-array body + idempotent removal of non-member carol
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "Remove", "path": "members", "value": [{ "value": "%s" }, { "value": "%s" }] }
								  ]
								}
								""".formatted(bobId, carolId)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.members", hasSize(1)))
				.andExpect(jsonPath("$.members[0].value").value(aliceId.toString()));

		// Replace displayName (path-less) + replace members
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "replace", "value": { "displayName": "Core Platform" } },
								    { "op": "replace", "path": "members", "value": [{ "value": "%s" }, { "value": "%s" }] }
								  ]
								}
								""".formatted(bobId, carolId)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.displayName").value("Core Platform"))
				.andExpect(jsonPath("$.members", hasSize(2)))
				.andExpect(jsonPath("$.members[*].value", containsInAnyOrder(bobId.toString(), carolId.toString())));

		// Clear all members via remove path:"members" without value
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "remove", "path": "members" }
								  ]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.members", hasSize(0)));

		// Malformed PATCH path -> 400 invalidPath
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "remove", "path": "members[invalid op \\"x\\"]" }
								  ]
								}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.scimType").value("invalidPath"));

		// Cross-realm isolation: Realm B token cannot access Realm A group (401)
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), engId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmBToken.rawToken())))
				.andExpect(status().isUnauthorized());

		// 8. DELETE /Groups/{id} -> 204 and gone
		mockMvc.perform(delete("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), secId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isNoContent());

		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), secId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isNotFound());
	}

	@Test
	void populatesReadOnlyGroupsProjectionOnUsersEndpointsAndIgnoresClientSuppliedGroups() throws Exception {
		UUID aliceId = createScimUser(realmA, realmAToken, "alice.proj@acme.test", "Alice", "Proj");
		UUID bobId = createScimUser(realmA, realmAToken, "bob.proj@acme.test", "Bob", "Proj");

		UUID engId = createScimGroup(realmA, realmAToken, "Engineering", List.of(aliceId, bobId));
		UUID opsId = createScimGroup(realmA, realmAToken, "Operations", List.of(aliceId));

		// GET /Users/{id} exposes both direct groups with value, display, $ref, type="direct"
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.groups", hasSize(2)))
				.andExpect(jsonPath("$.groups[0].value").value(engId.toString()))
				.andExpect(jsonPath("$.groups[0].display").value("Engineering"))
				.andExpect(jsonPath("$.groups[0].$ref", endsWith("/realms/scim-grp-acme/scim/v2/Groups/" + engId)))
				.andExpect(jsonPath("$.groups[0].type").value("direct"))
				.andExpect(jsonPath("$.groups[1].value").value(opsId.toString()))
				.andExpect(jsonPath("$.groups[1].display").value("Operations"))
				.andExpect(jsonPath("$.groups[1].type").value("direct"));

		// GET /Users batch-populates groups for every returned user
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.Resources[?(@.id=='" + aliceId + "')].groups[*].display",
						containsInAnyOrder("Engineering", "Operations")))
				.andExpect(jsonPath("$.Resources[?(@.id=='" + bobId + "')].groups[*].display",
						hasItem("Engineering")))
				.andExpect(jsonPath("$.Resources[?(@.id=='" + bobId + "')].groups[0].value",
						hasItem(engId.toString())));

		// PUT /Users/{id} ignores client-supplied read-only `groups` and returns persisted groups
		mockMvc.perform(put("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "alice.proj@acme.test",
								  "name": { "givenName": "Alicia", "familyName": "Proj" },
								  "groups": [{ "value": "%s", "display": "Spoofed Group" }],
								  "active": true
								}
								""".formatted(UUID.randomUUID())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.name.givenName").value("Alicia"))
				.andExpect(jsonPath("$.groups", hasSize(2)))
				.andExpect(jsonPath("$.groups[*].display", containsInAnyOrder("Engineering", "Operations")));

		// GET /Users/{id}?excludedAttributes=groups omits groups
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("excludedAttributes", "groups"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.groups").doesNotExist());
	}

	@Test
	void enforcesOrganizationScopedIsolationAndSafeMultiOrgDeleteSemanticsForGroups() throws Exception {
		Organization orgA = organizationService.create(realmA.id(), "grp-org-alpha", "Group Org Alpha");
		Organization orgB = organizationService.create(realmA.id(), "grp-org-beta", "Group Org Beta");
		ScimTokenCreated orgAToken = scimTokenService.createToken(realmA.id(), orgA.id(), "Alpha SCIM", null, "admin");
		ScimTokenCreated orgBToken = scimTokenService.createToken(realmA.id(), orgB.id(), "Beta SCIM", null, "admin");

		UUID alphaUserId = createScimUser(realmA, orgAToken, "alpha.member@alpha.test", "Alpha", "User");
		UUID betaUserId = createScimUser(realmA, orgBToken, "beta.member@beta.test", "Beta", "User");

		// Org A creates group -> auto-linked to Org A in organization_groups
		UUID alphaGroupId = createScimGroup(realmA, orgAToken, "Alpha Devs", List.of(alphaUserId));
		assertThat(organizationService.findGroup(realmA.id(), orgA.id(), alphaGroupId)).isPresent();
		assertThat(organizationService.findGroup(realmA.id(), orgB.id(), alphaGroupId)).isEmpty();

		// Org B creates group -> auto-linked to Org B
		UUID betaGroupId = createScimGroup(realmA, orgBToken, "Beta Devs", List.of(betaUserId));

		// Org A GET /Groups ONLY lists Org A's group
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(1))
				.andExpect(jsonPath("$.Resources[0].id").value(alphaGroupId.toString()));

		// Org A CANNOT GET, PUT, PATCH, or DELETE Org B's group (all 404 — zero cross-org enumeration)
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), betaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNotFound());

		mockMvc.perform(put("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), betaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "displayName": "Hijacked"
								}
								"""))
				.andExpect(status().isNotFound());

		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), betaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [{ "op": "replace", "path": "displayName", "value": "Hijacked" }]
								}
								"""))
				.andExpect(status().isNotFound());

		mockMvc.perform(delete("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), betaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNotFound());

		// Org A CANNOT add Org B-only user to Org A's group (400 invalidValue)
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), alphaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "add", "path": "members", "value": [{ "value": "%s" }] }
								  ]
								}
								""".formatted(betaUserId)))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.scimType").value("invalidValue"));

		// Add alphaUser to Org B + Org B's group, AND link alphaGroup to Org B (shared multi-org group with betaUser)
		organizationService.addMember(realmA.id(), orgB.id(), alphaUserId);
		groupService.addMember(realmA.id(), betaGroupId, alphaUserId);
		organizationService.linkGroup(realmA.id(), orgB.id(), alphaGroupId);
		groupService.addMember(realmA.id(), alphaGroupId, betaUserId);

		// Org A GET /Users/{alphaUserId} MUST NOT leak Org B's betaGroup
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), alphaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.groups", hasSize(1)))
				.andExpect(jsonPath("$.groups[0].value").value(alphaGroupId.toString()))
				.andExpect(jsonPath("$.groups[0].display").value("Alpha Devs"));

		// Org A GET /Groups/{alphaGroupId} MUST ONLY expose Org A members (hides betaUser who is only in Org B)
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), alphaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.members", hasSize(1)))
				.andExpect(jsonPath("$.members[0].value").value(alphaUserId.toString()));

		// Org A filter=members.value eq "<betaUserId>" MUST NOT leak out-of-org membership
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.param("filter", "members.value eq \"" + betaUserId + "\""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(0));

		// Safe multi-org DELETE: alphaGroup is linked to BOTH Org A and Org B -> Org A DELETE unlinks only, preserves for Org B
		mockMvc.perform(delete("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), alphaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNoContent());

		assertThat(organizationService.findGroup(realmA.id(), orgA.id(), alphaGroupId)).isEmpty();
		assertThat(organizationService.findGroup(realmA.id(), orgB.id(), alphaGroupId)).isPresent();
		assertThat(groupService.findById(realmA.id(), alphaGroupId)).isPresent();

		// Org A no longer sees alphaGroup; Org B still sees alphaGroup with both org B members
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), alphaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNotFound());
		mockMvc.perform(get("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), alphaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgBToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.members", hasSize(2)));

		// Single-org DELETE: betaGroup belongs ONLY to Org B -> Org B DELETE hard-deletes betaGroup
		mockMvc.perform(delete("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), betaGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgBToken.rawToken())))
				.andExpect(status().isNoContent());
		assertThat(groupService.findById(realmA.id(), betaGroupId)).isEmpty();
	}

	@Test
	void orgScopedScimPreventsSharedGroupRenameExternalIdMutationAndUniquenessEnumeration() throws Exception {
		Organization orgA = organizationService.create(realmA.id(), "shared-grp-a", "Shared Grp Org A");
		Organization orgB = organizationService.create(realmA.id(), "shared-grp-b", "Shared Grp Org B");
		ScimTokenCreated orgAToken = scimTokenService.createToken(realmA.id(), orgA.id(), "Org A SCIM", null, "admin");
		ScimTokenCreated orgBToken = scimTokenService.createToken(realmA.id(), orgB.id(), "Org B SCIM", null, "admin");

		UUID userA1 = createScimUser(realmA, orgAToken, "ga1@alpha.test", "Alpha", "One");
		UUID userA2 = createScimUser(realmA, orgAToken, "ga2@alpha.test", "Alpha", "Two");
		UUID userOutside = userService.create(realmA.id(), "outsider", "outsider@realm.test", "Out", "Sider").id();

		// 1. Group linked to BOTH Org-A and Org-B
		UUID sharedGroupId = groupService.createScimGroup(realmA.id(), "Shared Platform", "ext-shared-grp").id();
		organizationService.linkGroup(realmA.id(), orgA.id(), sharedGroupId);
		organizationService.linkGroup(realmA.id(), orgB.id(), sharedGroupId);
		groupService.addMember(realmA.id(), sharedGroupId, userA1);

		// Org-A CANNOT rename or change externalId via PATCH or PUT (403 Forbidden)
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), sharedGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [{ "op": "replace", "path": "displayName", "value": "Hijacked Name" }]
								}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.status").value("403"));

		mockMvc.perform(put("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), sharedGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "displayName": "Shared Platform",
								  "externalId": "hijacked-ext-id",
								  "members": [{ "value": "%s" }]
								}
								""".formatted(userA1)))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.status").value("403"));

		assertThat(groupService.getById(realmA.id(), sharedGroupId).name()).isEqualTo("Shared Platform");
		assertThat(groupService.getById(realmA.id(), sharedGroupId).scimExternalId()).isEqualTo("ext-shared-grp");

		// Membership-only update on shared group WITHOUT mutating displayName/externalId STILL succeeds
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), sharedGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [{ "op": "add", "path": "members", "value": [{ "value": "%s" }] }]
								}
								""".formatted(userA2)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.members", hasSize(2)));

		// 2. Group linked only to Org-A but containing a member outside Org-A -> cannot rename/change externalId
		UUID outMemberGroupId = groupService.createScimGroup(realmA.id(), "Cross-Boundary Group", "ext-cross-grp").id();
		organizationService.linkGroup(realmA.id(), orgA.id(), outMemberGroupId);
		groupService.addMember(realmA.id(), outMemberGroupId, userOutside);

		mockMvc.perform(patch("/realms/{realm}/scim/v2/Groups/{id}", realmA.name(), outMemberGroupId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [{ "op": "replace", "path": "displayName", "value": "Renamed Outside" }]
								}
								"""))
				.andExpect(status().isForbidden());
		assertThat(groupService.getById(realmA.id(), outMemberGroupId).name()).isEqualTo("Cross-Boundary Group");

		// 3. P2-5: Org-scoped group uniqueness conflicts return generic 409 detail without leaking field or value
		mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgBToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "externalId": "secret-orgb-group-ext",
								  "displayName": "Secret OrgB Board"
								}
								"""))
				.andExpect(status().isCreated());

		MvcResult nameConflict = mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "displayName": "Secret OrgB Board"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.scimType").value("uniqueness"))
				.andReturn();
		String detail1 = JSON_MAPPER.readTree(nameConflict.getResponse().getContentAsString()).get("detail").asString();

		MvcResult extConflict = mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "externalId": "secret-orgb-group-ext",
								  "displayName": "Other Alpha Group"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.scimType").value("uniqueness"))
				.andReturn();
		String detail2 = JSON_MAPPER.readTree(extConflict.getResponse().getContentAsString()).get("detail").asString();

		assertThat(detail1).isEqualTo(detail2);
		assertThat(detail1)
				.doesNotContainIgnoringCase("displayName")
				.doesNotContainIgnoringCase("externalId")
				.doesNotContain("Secret OrgB Board")
				.doesNotContain("secret-orgb-group-ext");
	}

	private UUID createScimUser(
			Realm realm,
			ScimTokenCreated token,
			String userName,
			String givenName,
			String familyName
	) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realm.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(token.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "%s",
								  "name": { "givenName": "%s", "familyName": "%s" },
								  "active": true
								}
								""".formatted(userName, givenName, familyName)))
				.andExpect(status().isCreated())
				.andReturn();
		return UUID.fromString(
				JSON_MAPPER.readTree(result.getResponse().getContentAsString()).get("id").asString());
	}

	private UUID createScimGroup(
			Realm realm,
			ScimTokenCreated token,
			String displayName,
			List<UUID> memberIds
	) throws Exception {
		StringBuilder membersJson = new StringBuilder("[");
		for (int i = 0; i < memberIds.size(); i++) {
			if (i > 0) {
				membersJson.append(',');
			}
			membersJson.append("{\"value\":\"").append(memberIds.get(i)).append("\"}");
		}
		membersJson.append(']');

		MvcResult result = mockMvc.perform(post("/realms/{realm}/scim/v2/Groups", realm.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(token.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
								  "displayName": "%s",
								  "members": %s
								}
								""".formatted(displayName, membersJson)))
				.andExpect(status().isCreated())
				.andReturn();
		return UUID.fromString(
				JSON_MAPPER.readTree(result.getResponse().getContentAsString()).get("id").asString());
	}

	private static String bearer(String rawToken) {
		return "Bearer " + rawToken;
	}

}
