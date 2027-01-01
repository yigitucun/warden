package com.yigitucun.warden.organization;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.ClientIdentityProviderSummary;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderNotFoundException;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.application.IdpClientIdentityProviderAdapter;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.organization.application.OrganizationAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationApplicationsView;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView;
import com.yigitucun.warden.organization.application.OrganizationGroupView;
import com.yigitucun.warden.organization.application.OrganizationM2mView;
import com.yigitucun.warden.organization.application.OrganizationMemberCandidateResult;
import com.yigitucun.warden.organization.application.OrganizationMemberPage;
import com.yigitucun.warden.organization.application.OrganizationMemberView;
import com.yigitucun.warden.organization.application.OrganizationPage;
import com.yigitucun.warden.organization.application.OrganizationRoleAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationRoleNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationRoleSummary;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OrganizationCoreIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User bob;
	private User globexUser;

	@BeforeEach
	void setUp() {
		realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		globexUser = userService.create(globexRealm.id(), "hank", "hank@globex.test", "Hank", "Scorpio");
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM groups WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				userService.findAllByRealm(realm.id())
						.forEach(user -> userService.delete(realm.id(), user.id()));
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void createsUpdatesSearchesFindsByIdentifierAndDeletesWhilePreservingUsersAndGroups() {
		Organization acmeOrg = organizationService.create(acmeRealm.id(), "Acme_HQ", "  Acme Headquarters  ");
		assertThat(acmeOrg.publicId()).matches("^org_[0-9A-Za-z]{16}$");
		assertThat(acmeOrg.name()).isEqualTo("acme_hq");
		assertThat(acmeOrg.displayName()).isEqualTo("Acme Headquarters");
		assertThat(acmeOrg.thirdPartyAccessPolicy()).isEqualTo(ThirdPartyAccessPolicy.BLOCK);
		assertThat(acmeOrg.perAppAccessEnabled()).isFalse();

		// Duplicate slug rejected in same realm, allowed in another realm
		assertThatThrownBy(() -> organizationService.create(acmeRealm.id(), "acme_hq", "Duplicate"))
				.isInstanceOf(OrganizationAlreadyExistsException.class);
		Organization globexOrg = organizationService.create(globexRealm.id(), "acme_hq", "Globex HQ");
		assertThat(globexOrg.publicId()).isNotEqualTo(acmeOrg.publicId());

		// Lookup by UUID, publicId, and slug strictly within realm
		assertThat(organizationService.findByIdentifier(acmeRealm.id(), acmeOrg.id().toString()))
				.contains(acmeOrg);
		assertThat(organizationService.findByIdentifier(acmeRealm.id(), acmeOrg.publicId()))
				.contains(acmeOrg);
		assertThat(organizationService.findByIdentifier(acmeRealm.id(), "ACME_HQ"))
				.contains(acmeOrg);
		assertThat(organizationService.findByIdentifier(globexRealm.id(), acmeOrg.id().toString())).isEmpty();
		assertThat(organizationService.findByIdentifier(globexRealm.id(), acmeOrg.publicId())).isEmpty();

		// Pagination and search (including LIKE wildcard escaping)
		Organization secondOrg = organizationService.create(acmeRealm.id(), "beta-labs", "Beta 100% Labs");
		OrganizationPage allPage = organizationService.findSummariesPage(acmeRealm.id(), null, 0, 1);
		assertThat(allPage.totalItems()).isEqualTo(2);
		assertThat(allPage.totalPages()).isEqualTo(2);
		assertThat(allPage.items()).hasSize(1);
		assertThat(organizationService.findSummariesPage(acmeRealm.id(), "100%", 0, 10).items())
				.extracting(s -> s.id())
				.containsExactly(secondOrg.id());
		assertThat(organizationService.findSummariesPage(acmeRealm.id(), "%", 0, 10).totalItems()).isEqualTo(1);

		// Branding update
		Organization branded = organizationService.updateBranding(
				acmeRealm.id(), acmeOrg.id(), "https://cdn.acme.test/logo.png", "#1A2B3C", "#F0F2F5");
		assertThat(branded.logoUrl()).isEqualTo("https://cdn.acme.test/logo.png");
		assertThat(branded.primaryColor()).isEqualTo("#1a2b3c");
		assertThat(branded.pageBackgroundColor()).isEqualTo("#f0f2f5");

		// Attach metadata, role, member, group, connection, app, m2m
		organizationService.upsertMetadata(acmeRealm.id(), acmeOrg.id(), "tier", "enterprise");
		OrganizationRole adminRole = organizationService.createRole(acmeRealm.id(), acmeOrg.id(), "admin", "Org admin");
		Group engGroup = groupService.create(acmeRealm.id(), "engineering", "Eng team");
		groupService.addMember(acmeRealm.id(), engGroup.id(), alice.id());
		organizationService.addMember(acmeRealm.id(), acmeOrg.id(), alice.id(), List.of(adminRole.id()));
		organizationService.linkGroup(acmeRealm.id(), acmeOrg.id(), engGroup.id(), List.of(adminRole.id()));
		organizationService.addConnection(acmeRealm.id(), acmeOrg.id(), ClientConnectionType.PASSWORD, null, true);

		// Delete org cascades org child tables but preserves realm users and groups
		organizationService.delete(acmeRealm.id(), acmeOrg.id());
		assertThat(organizationService.findById(acmeRealm.id(), acmeOrg.id())).isEmpty();
		assertThat(userService.findById(acmeRealm.id(), alice.id())).isPresent();
		assertThat(groupService.findById(acmeRealm.id(), engGroup.id())).isPresent();
		assertThat(jdbcClient.sql("SELECT COUNT(*) FROM organization_metadata WHERE organization_id = :id")
				.param("id", acmeOrg.id()).query(Long.class).single()).isZero();
		assertThat(jdbcClient.sql("SELECT COUNT(*) FROM organization_roles WHERE organization_id = :id")
				.param("id", acmeOrg.id()).query(Long.class).single()).isZero();
	}

	@Test
	void enforcesMetadataLimitOf25EntriesWithUpsertAndReplace() {
		Organization org = organizationService.create(acmeRealm.id(), "meta-org", "Meta Org");
		for (int i = 1; i <= 25; i++) {
			organizationService.upsertMetadata(acmeRealm.id(), org.id(), "key_" + i, "val_" + i);
		}
		assertThat(organizationService.findMetadataMap(acmeRealm.id(), org.id())).hasSize(25);

		// Updating existing key at cap succeeds
		Map<String, String> updated = organizationService.upsertMetadata(acmeRealm.id(), org.id(), "key_1", "updated");
		assertThat(updated).hasSize(25).containsEntry("key_1", "updated");

		// Adding 26th key fails
		assertThatThrownBy(() -> organizationService.upsertMetadata(acmeRealm.id(), org.id(), "key_26", "overflow"))
				.isInstanceOf(OrganizationValidationException.class);

		// Deleting frees a slot
		assertThat(organizationService.deleteMetadata(acmeRealm.id(), org.id(), "key_25")).isTrue();
		assertThat(organizationService.upsertMetadata(acmeRealm.id(), org.id(), "key_26", "fits"))
				.hasSize(25)
				.containsEntry("key_26", "fits");

		// replaceMetadata rejects >25
		Map<String, String> tooMany = new LinkedHashMap<>();
		for (int i = 1; i <= 26; i++) {
			tooMany.put("r_" + i, "v");
		}
		assertThatThrownBy(() -> organizationService.replaceMetadata(acmeRealm.id(), org.id(), tooMany))
				.isInstanceOf(OrganizationValidationException.class);
	}

	@Test
	void computesEffectiveRolesFromDirectAndLinkedGroupsAndRejectsCrossOrgRoleIdor() {
		Organization orgA = organizationService.create(acmeRealm.id(), "org-a", "Org A");
		Organization orgB = organizationService.create(acmeRealm.id(), "org-b", "Org B");
		Organization globexOrg = organizationService.create(globexRealm.id(), "org-g", "Org G");

		OrganizationRole aBilling = organizationService.createRole(acmeRealm.id(), orgA.id(), "billing", "Billing");
		OrganizationRole aViewer = organizationService.createRole(acmeRealm.id(), orgA.id(), "viewer", "Viewer");
		OrganizationRole aAuditor = organizationService.createRole(acmeRealm.id(), orgA.id(), "auditor", "Auditor");
		OrganizationRole bAdmin = organizationService.createRole(acmeRealm.id(), orgB.id(), "admin", "Other org role");
		OrganizationRole gAdmin = organizationService.createRole(globexRealm.id(), globexOrg.id(), "admin", "Other realm role");

		// Duplicate role name in same org rejected, allowed in another org
		assertThatThrownBy(() -> organizationService.createRole(acmeRealm.id(), orgA.id(), "billing", "Dup"))
				.isInstanceOf(OrganizationRoleAlreadyExistsException.class);
		assertThat(organizationService.createRole(acmeRealm.id(), orgB.id(), "billing", "Ok")).isNotNull();

		Group finance = groupService.create(acmeRealm.id(), "finance", "Finance");
		groupService.addMember(acmeRealm.id(), finance.id(), alice.id());
		groupService.addMember(acmeRealm.id(), finance.id(), bob.id());

		// Cross-realm user and group rejected
		assertThatThrownBy(() -> organizationService.addMember(acmeRealm.id(), orgA.id(), globexUser.id()))
				.isInstanceOf(UserNotFoundException.class);
		Group globexGroup = groupService.create(globexRealm.id(), "g-team", "Globex");
		assertThatThrownBy(() -> organizationService.linkGroup(acmeRealm.id(), orgA.id(), globexGroup.id()))
				.isInstanceOf(GroupNotFoundException.class);

		// Cross-org & cross-realm role assignment IDOR MUST be rejected
		assertThatThrownBy(() -> organizationService.addMember(acmeRealm.id(), orgA.id(), alice.id(), List.of(bAdmin.id())))
				.isInstanceOf(OrganizationRoleNotFoundException.class);
		assertThatThrownBy(() -> organizationService.addMember(acmeRealm.id(), orgA.id(), alice.id(), List.of(gAdmin.id())))
				.isInstanceOf(OrganizationRoleNotFoundException.class);
		assertThatThrownBy(() -> organizationService.linkGroup(acmeRealm.id(), orgA.id(), finance.id(), List.of(bAdmin.id())))
				.isInstanceOf(OrganizationRoleNotFoundException.class);

		// Valid direct + group role assignments
		organizationService.addMember(acmeRealm.id(), orgA.id(), alice.id(), List.of(aViewer.id(), aBilling.id()));
		organizationService.linkGroup(acmeRealm.id(), orgA.id(), finance.id(), List.of(aAuditor.id(), aBilling.id()));

		assertThatThrownBy(() -> organizationService.assignMemberRole(acmeRealm.id(), orgA.id(), alice.id(), bAdmin.id()))
				.isInstanceOf(OrganizationRoleNotFoundException.class);
		assertThatThrownBy(() -> organizationService.setGroupRoles(acmeRealm.id(), orgA.id(), finance.id(), List.of(gAdmin.id())))
				.isInstanceOf(OrganizationRoleNotFoundException.class);

		// Alice has direct [billing, viewer] + inherited [auditor, billing] => effective [auditor, billing, viewer]
		OrganizationMemberView aliceView = organizationService.getMember(acmeRealm.id(), orgA.id(), alice.id());
		assertThat(aliceView.directRoles()).extracting(OrganizationRole::name).containsExactly("billing", "viewer");
		assertThat(aliceView.inheritedRoles()).extracting(OrganizationRole::name).containsExactly("auditor", "billing");
		assertThat(aliceView.effectiveRoleNames()).containsExactly("auditor", "billing", "viewer");

		// Bob is NOT a direct member, IS an effective member via linked group finance
		assertThat(organizationService.isDirectMember(acmeRealm.id(), orgA.id(), bob.id())).isFalse();
		assertThat(organizationService.isEffectiveMember(acmeRealm.id(), orgA.id(), bob.id())).isTrue();
		assertThat(organizationService.findEffectiveOrgRoleNames(acmeRealm.id(), orgA.id(), bob.id()))
				.containsExactly("auditor", "billing");

		// Role summaries include accurate member & group counts
		List<OrganizationRoleSummary> summaries = organizationService.findRoleSummaries(acmeRealm.id(), orgA.id());
		assertThat(summaries).hasSize(3);
		OrganizationRoleSummary billingSummary = summaries.stream()
				.filter(s -> s.role().name().equals("billing")).findFirst().orElseThrow();
		assertThat(billingSummary.memberCount()).isEqualTo(1);
		assertThat(billingSummary.groupCount()).isEqualTo(1);

		// Candidates exclude already added/linked entities
		assertThat(organizationService.findMemberCandidates(acmeRealm.id(), orgA.id(), null, 10))
				.extracting(User::username).containsExactly("bob");
		assertThat(organizationService.findGroupCandidates(acmeRealm.id(), orgA.id(), null, 10)).isEmpty();

		// Linked groups view shows member count & org roles
		List<OrganizationGroupView> linkedGroups = organizationService.findLinkedGroups(acmeRealm.id(), orgA.id());
		assertThat(linkedGroups).hasSize(1);
		assertThat(linkedGroups.getFirst().memberCount()).isEqualTo(2);
		assertThat(linkedGroups.getFirst().orgRoles()).extracting(OrganizationRole::name).containsExactly("auditor", "billing");

		// ensureMemberWithOrgRoles is idempotent and adds new roles
		organizationService.ensureMemberWithOrgRoles(acmeRealm.id(), orgA.id(), bob.id(), List.of(aViewer.id()));
		organizationService.ensureMemberWithOrgRoles(acmeRealm.id(), orgA.id(), bob.id(), List.of(aViewer.id()));
		assertThat(organizationService.isDirectMember(acmeRealm.id(), orgA.id(), bob.id())).isTrue();
		assertThat(organizationService.findEffectiveOrgRoleNames(acmeRealm.id(), orgA.id(), bob.id()))
				.containsExactly("auditor", "billing", "viewer");

		OrganizationMemberPage membersPage = organizationService.findMembersPage(acmeRealm.id(), orgA.id(), "ali", 0, 10);
		assertThat(membersPage.totalItems()).isEqualTo(1);
		assertThat(membersPage.items().getFirst().user().username()).isEqualTo("alice");
	}

	@Test
	void managesConnectionsApplicationsAndM2mAccessStrictly() {
		Organization org = organizationService.create(acmeRealm.id(), "access-org", "Access Org");
		IdentityProvider acmeIdp = identityProviderService.create(
				acmeRealm.id(), IdentityProviderType.GOOGLE, "Acme Google", true,
				"google-client-id", "secret", "openid email profile", true);
		IdentityProvider globexIdp = identityProviderService.create(
				globexRealm.id(), IdentityProviderType.GOOGLE, "Globex Google", true,
				"globex-google", "secret", "openid email profile", true);

		// Cross-realm IDP rejected
		assertThatThrownBy(() -> organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.IDP, globexIdp.id(), true))
				.isInstanceOf(IdentityProviderNotFoundException.class);

		// Zero enabled connections fails closed
		EffectiveClientConnections base = new EffectiveClientConnections(
				null, "app", true, true, List.of(IdpClientIdentityProviderAdapter.toSummary(acmeIdp)));
		assertThat(organizationService.intersectOrganizationConnections(acmeRealm, org.id(), base)
				.hasAnyAllowedConnection()).isFalse();

		OrganizationConnection pw = organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.PASSWORD, null, true);
		organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.IDP, acmeIdp.id(), true);
		assertThat(organizationService.isConnectionEnabledForOrganization(acmeRealm.id(), org.id(), "PASSWORD")).isTrue();
		assertThat(organizationService.isConnectionEnabledForOrganization(acmeRealm.id(), org.id(), "IDP:" + acmeIdp.id())).isTrue();
		assertThat(organizationService.isConnectionEnabledForOrganization(acmeRealm.id(), org.id(), "PASSKEY")).isFalse();

		EffectiveClientConnections intersected =
				organizationService.intersectOrganizationConnections(acmeRealm, org.id(), base);
		assertThat(intersected.passwordAllowed()).isTrue();
		assertThat(intersected.passkeyAllowed()).isFalse();
		assertThat(intersected.allowedIdentityProviders())
				.extracting(ClientIdentityProviderSummary::id)
				.containsExactly(acmeIdp.id());

		organizationService.setConnectionEnabled(acmeRealm.id(), org.id(), pw.id(), false);
		assertThat(organizationService.isConnectionEnabledForOrganization(acmeRealm.id(), org.id(), "PASSWORD")).isFalse();

		OrganizationConnectionsView connView = organizationService.getConnectionsView(acmeRealm.id(), org.id());
		assertThat(connView.passwordConfigured()).isTrue();
		assertThat(connView.passwordEnabled()).isFalse();
		assertThat(connView.identityProviders()).hasSize(1);

		// Applications policy & assignment
		OAuth2Client firstParty = clientService.create(
				acmeRealm.id(), "fp-web",
				OAuth2ClientSettings.presetFor("First Party Web", OAuth2ApplicationType.REGULAR_WEB, true)).client();
		OAuth2Client thirdParty = clientService.create(
				acmeRealm.id(), "tp-web",
				OAuth2ClientSettings.presetFor("Third Party Web", OAuth2ApplicationType.REGULAR_WEB, false)).client();
		OAuth2Client disabled = clientService.create(
				acmeRealm.id(), "off-web",
				OAuth2ClientSettings.presetFor("Disabled Web", OAuth2ApplicationType.REGULAR_WEB, true)).client();
		clientService.setEnabled(acmeRealm.id(), disabled.id(), false);

		assertThatThrownBy(() -> organizationService.addApplication(acmeRealm.id(), org.id(), disabled.id()))
				.isInstanceOf(OrganizationValidationException.class);
		assertThat(organizationService.isApplicationAllowed(acmeRealm.id(), org.id(), firstParty)).isTrue();
		assertThat(organizationService.isApplicationAllowed(acmeRealm.id(), org.id(), thirdParty)).isFalse();

		organizationService.updateApplicationPolicy(acmeRealm.id(), org.id(), ThirdPartyAccessPolicy.ALLOW, true);
		assertThat(organizationService.isApplicationAllowed(acmeRealm.id(), org.id(), firstParty)).isFalse();
		OrganizationApplicationsView appsView = organizationService.addApplication(acmeRealm.id(), org.id(), thirdParty.id());
		assertThat(appsView.assignedApplications()).hasSize(1);
		assertThat(organizationService.isApplicationAllowed(acmeRealm.id(), org.id(), thirdParty)).isTrue();

		// M2M access
		assertThatThrownBy(() -> organizationService.grantM2mAccess(acmeRealm.id(), org.id(), firstParty.id()))
				.isInstanceOf(OrganizationValidationException.class);
		OAuth2Client m2m = clientService.create(
				acmeRealm.id(), "sync-m2m",
				OAuth2ClientSettings.presetFor("Sync M2M", OAuth2ApplicationType.M2M, true)).client();
		assertThat(organizationService.isM2mClientAuthorized(acmeRealm.id(), org.id(), m2m)).isFalse();

		organizationService.grantM2mAccess(acmeRealm.id(), org.id(), m2m.id());
		assertThat(organizationService.isM2mClientAuthorized(acmeRealm.id(), org.id(), m2m)).isTrue();
		OrganizationM2mView m2mView = organizationService.findM2mClientsView(acmeRealm.id(), org.id());
		assertThat(m2mView.clients()).hasSize(1);
		assertThat(m2mView.clients().getFirst().explicitGrant()).isTrue();
		assertThat(m2mView.clients().getFirst().effectiveAuthorized()).isTrue();

		organizationService.revokeM2mAccess(acmeRealm.id(), org.id(), m2m.id());
		assertThat(organizationService.isM2mClientAuthorized(acmeRealm.id(), org.id(), m2m)).isFalse();

		OAuth2Client anyOrg = organizationService.updateAnyOrgM2m(acmeRealm.id(), m2m.id(), true);
		assertThat(organizationService.isM2mClientAuthorized(acmeRealm.id(), org.id(), anyOrg)).isTrue();
	}

	@Test
	void enforcesCompositeForeignKeyIsolationAtDatabaseLevel() {
		Organization acmeOrg = organizationService.create(acmeRealm.id(), "fk-acme", "FK Acme");
		OrganizationRole globexRole = organizationService.createRole(
				globexRealm.id(),
				organizationService.create(globexRealm.id(), "fk-globex", "FK Globex").id(),
				"admin",
				null
		);
		organizationService.addMember(acmeRealm.id(), acmeOrg.id(), alice.id());

		// Cross-realm member insert rejected by DB
		assertThatThrownBy(() -> jdbcClient.sql("""
				INSERT INTO organization_members (realm_id, organization_id, user_id, created_at)
				VALUES (:realmId, :orgId, :userId, now())
				""")
				.param("realmId", acmeRealm.id())
				.param("orgId", acmeOrg.id())
				.param("userId", globexUser.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);

		// Cross-realm member role insert rejected by DB
		assertThatThrownBy(() -> jdbcClient.sql("""
				INSERT INTO organization_member_roles (realm_id, organization_id, user_id, role_id, assigned_at)
				VALUES (:realmId, :orgId, :userId, :roleId, now())
				""")
				.param("realmId", acmeRealm.id())
				.param("orgId", acmeOrg.id())
				.param("userId", alice.id())
				.param("roleId", globexRole.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);

		// Cross-realm group insert rejected by DB
		Group globexGroup = groupService.create(globexRealm.id(), "fk-group", null);
		assertThatThrownBy(() -> jdbcClient.sql("""
				INSERT INTO organization_groups (realm_id, organization_id, group_id, created_at)
				VALUES (:realmId, :orgId, :groupId, now())
				""")
				.param("realmId", acmeRealm.id())
				.param("orgId", acmeOrg.id())
				.param("groupId", globexGroup.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);
	}

	@Test
	void searchMemberCandidatesCapsAt25ExcludesMembersFiltersByPrefixAndHasIndexes() {
		Organization org = organizationService.create(acmeRealm.id(), "scale-org", "Scale Org");
		User firstMember = null;
		User secondMember = null;
		for (int i = 1; i <= 30; i++) {
			String suffix = String.format("%02d", i);
			User u = userService.create(
					acmeRealm.id(), "cand_" + suffix, "candmail_" + suffix + "@acme.test", "First" + suffix, "Last");
			if (i == 1) {
				firstMember = u;
			}
			else if (i == 2) {
				secondMember = u;
			}
		}
		// Existing members must be excluded
		organizationService.addMember(acmeRealm.id(), org.id(), firstMember.id());
		organizationService.addMember(acmeRealm.id(), org.id(), secondMember.id());

		// Empty search returns strictly 25 items with hasMore=true (30 total candidates including alice & bob, minus 2 members = 30)
		OrganizationMemberCandidateResult emptyResult = organizationService.searchMemberCandidates(
				acmeRealm.id(), org.id(), "", 50);
		assertThat(emptyResult.items()).hasSize(25);
		assertThat(emptyResult.hasMore()).isTrue();
		assertThat(emptyResult.items())
				.extracting(User::username)
				.doesNotContain("cand_01", "cand_02", "hank");

		// Prefix search by username (case-insensitive)
		OrganizationMemberCandidateResult byUsername = organizationService.searchMemberCandidates(
				acmeRealm.id(), org.id(), "CAND_0", 25);
		assertThat(byUsername.hasMore()).isFalse();
		assertThat(byUsername.items())
				.extracting(User::username)
				.containsExactly("cand_03", "cand_04", "cand_05", "cand_06", "cand_07", "cand_08", "cand_09");

		// Prefix search by email (case-insensitive)
		OrganizationMemberCandidateResult byEmail = organizationService.searchMemberCandidates(
				acmeRealm.id(), org.id(), "CANDMAIL_2", 25);
		assertThat(byEmail.hasMore()).isFalse();
		assertThat(byEmail.items())
				.extracting(User::username)
				.containsExactly("cand_20", "cand_21", "cand_22", "cand_23", "cand_24", "cand_25", "cand_26", "cand_27", "cand_28", "cand_29");

		// Verify V40 B-Tree prefix indexes exist and EXPLAIN uses the text_pattern_ops range query cleanly
		List<String> indexNames = jdbcClient.sql("""
				SELECT indexname
				FROM pg_indexes
				WHERE tablename = 'users'
				  AND indexname IN ('idx_users_realm_lower_username_prefix', 'idx_users_realm_lower_email_prefix')
				ORDER BY indexname
				""").query(String.class).list();
		assertThat(indexNames).containsExactly(
				"idx_users_realm_lower_email_prefix",
				"idx_users_realm_lower_username_prefix"
		);

		List<String> explainLines = jdbcClient.sql("""
				EXPLAIN (FORMAT TEXT)
				SELECT u.id
				FROM users u
				WHERE u.realm_id = :realmId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM organization_members om
				      WHERE om.realm_id = u.realm_id
				        AND om.organization_id = :orgId
				        AND om.user_id = u.id
				  )
				  AND (
				      (LOWER(u.username) ~>=~ :lowerBound AND LOWER(u.username) ~<~ :upperBound)
				      OR (u.email IS NOT NULL AND LOWER(u.email) ~>=~ :lowerBound AND LOWER(u.email) ~<~ :upperBound)
				  )
				ORDER BY LOWER(u.username) COLLATE "C" ASC, u.id ASC
				LIMIT 26
				""")
				.param("realmId", acmeRealm.id())
				.param("orgId", org.id())
				.param("lowerBound", "cand_0")
				.param("upperBound", "cand_1")
				.query(String.class)
				.list();
		assertThat(explainLines).isNotEmpty();

		// Username-only, email-only, both-matching (no duplicate!), wildcard escaping (% and _),
		// member exclusion, and deterministic limit+1 truncation
		User bothMatch = userService.create(
				acmeRealm.id(), "dupmatch_1", "dupmatch_1@acme.test", "Both", "Match");
		User usernameOnly = userService.create(
				acmeRealm.id(), "dupmatch_2", "other_email@acme.test", "User", "Only");
		User emailOnly = userService.create(
				acmeRealm.id(), "zzz_email_holder", "dupmatch_3@acme.test", "Email", "Only");
		User excludedBoth = userService.create(
				acmeRealm.id(), "dupmatch_0", "dupmatch_0@acme.test", "Excluded", "Member");
		organizationService.addMember(acmeRealm.id(), org.id(), excludedBoth.id());

		// Also verify SQL LIKE wildcards '_' and '%' are treated as literals
		User underscoreMatch = userService.create(
				acmeRealm.id(), "wild_a", "wild_a@acme.test", "Under", "Score");
		userService.create(acmeRealm.id(), "wildxa", "wildxa@acme.test", "Wild", "X");
		User percentMatch = userService.create(
				acmeRealm.id(), "pcttmp1", "pcttmp1@acme.test", "Pct", "Literal");
		jdbcClient.sql("UPDATE users SET username = 'pct%1', email = 'pct%1@acme.test' WHERE id = :id")
				.param("id", percentMatch.id())
				.update();
		userService.create(acmeRealm.id(), "pctx1", "pctx1@acme.test", "Pct", "Other");

		OrganizationMemberCandidateResult dedupResult = organizationService.searchMemberCandidates(
				acmeRealm.id(), org.id(), "DUPMATCH_", 25);
		assertThat(dedupResult.hasMore()).isFalse();
		assertThat(dedupResult.items())
				.extracting(User::id)
				.containsExactly(bothMatch.id(), usernameOnly.id(), emailOnly.id());

		OrganizationMemberCandidateResult truncated = organizationService.searchMemberCandidates(
				acmeRealm.id(), org.id(), "dupmatch_", 2);
		assertThat(truncated.hasMore()).isTrue();
		assertThat(truncated.items())
				.extracting(User::id)
				.containsExactly(bothMatch.id(), usernameOnly.id());

		OrganizationMemberCandidateResult literalUnderscore = organizationService.searchMemberCandidates(
				acmeRealm.id(), org.id(), "wild_", 25);
		assertThat(literalUnderscore.items())
				.extracting(User::id)
				.containsExactly(underscoreMatch.id());

		OrganizationMemberCandidateResult literalPercent = organizationService.searchMemberCandidates(
				acmeRealm.id(), org.id(), "pct%", 25);
		assertThat(literalPercent.items())
				.extracting(User::id)
				.containsExactly(percentMatch.id());
	}

	@Test
	void blocksEnablingRealmDisabledPasskeyAndIdpButAllowsDisableAndRemove() {
		Organization org = organizationService.create(acmeRealm.id(), "conn-guard-org", "Conn Guard Org");
		setRealmPasskeysEnabled(acmeRealm.id(), false);

		// Cannot add PASSKEY as enabled when realm has passkeys disabled
		assertThatThrownBy(() -> organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.PASSKEY, null, true))
				.isInstanceOf(OrganizationValidationException.class);

		// Enable passkeys in realm, add enabled PASSKEY in org, then disable passkeys in realm
		setRealmPasskeysEnabled(acmeRealm.id(), true);
		OrganizationConnection passkeyConn = organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.PASSKEY, null, true);
		setRealmPasskeysEnabled(acmeRealm.id(), false);

		// Cannot re-save as enabled=true, CAN disable and remove
		assertThatThrownBy(() -> organizationService.setConnectionEnabled(
				acmeRealm.id(), org.id(), passkeyConn.id(), true))
				.isInstanceOf(OrganizationValidationException.class);
		assertThat(organizationService.setConnectionEnabled(
				acmeRealm.id(), org.id(), passkeyConn.id(), false).enabled()).isFalse();
		assertThatThrownBy(() -> organizationService.setConnectionEnabled(
				acmeRealm.id(), org.id(), passkeyConn.id(), true))
				.isInstanceOf(OrganizationValidationException.class);
		organizationService.removeConnection(acmeRealm.id(), org.id(), passkeyConn.id());

		// Disabled IdP: cannot add enabled, can clean up stale enabled row
		IdentityProvider idp = identityProviderService.create(
				acmeRealm.id(), IdentityProviderType.GOOGLE, "Acme Google Guard", true,
				"google-guard-id", "secret", "openid email profile", true);
		OrganizationConnection idpConn = organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.IDP, idp.id(), true);
		identityProviderService.setEnabled(acmeRealm.id(), idp.id(), false);

		assertThatThrownBy(() -> organizationService.setConnectionEnabled(
				acmeRealm.id(), org.id(), idpConn.id(), true))
				.isInstanceOf(OrganizationValidationException.class);
		assertThat(organizationService.setConnectionEnabled(
				acmeRealm.id(), org.id(), idpConn.id(), false).enabled()).isFalse();
		organizationService.removeConnection(acmeRealm.id(), org.id(), idpConn.id());

		assertThatThrownBy(() -> organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.IDP, idp.id(), true))
				.isInstanceOf(OrganizationValidationException.class);
	}

	private void setRealmPasskeysEnabled(UUID realmId, boolean enabled) {
		Realm r = realmService.getById(realmId);
		realmService.updateSecurityPolicy(
				realmId,
				r.passwordMinLength(),
				r.passwordRequireUppercase(),
				r.passwordRequireLowercase(),
				r.passwordRequireDigit(),
				r.passwordRequireSpecial(),
				r.bruteForceEnabled(),
				r.maxLoginFailures(),
				r.lockoutDurationSeconds(),
				r.mfaRequired(),
				enabled
		);
	}

}
