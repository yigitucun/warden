package com.yigitucun.warden.organization;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.web.AdminApiExceptionHandler;
import com.yigitucun.warden.api.web.OrganizationDomainApiController;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.organization.application.DnsTxtResolver;
import com.yigitucun.warden.organization.application.OrganizationDomainConflictException;
import com.yigitucun.warden.organization.application.OrganizationDomainNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class OrganizationDomainIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private OrganizationDomainService domainService;

	@Autowired
	private OrganizationDomainApiController domainApiController;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private DnsTxtResolver dnsTxtResolver;

	private Realm acmeRealm;
	private Realm otherRealm;
	private UUID orgAId;
	private String orgAPublicId;
	private UUID orgBId;
	private UUID otherRealmOrgId;

	@BeforeEach
	void setUp() {
		reset(dnsTxtResolver);
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		acmeRealm = realmService.create("dom-acme-" + suffix, "Acme");
		otherRealm = realmService.create("dom-other-" + suffix, "Other");
		orgAPublicId = "org_" + suffix + "AaBbCcDd";
		orgAId = insertOrganization(acmeRealm.id(), orgAPublicId, "org-a", "Org A");
		orgBId = insertOrganization(acmeRealm.id(), "org_" + suffix + "EeFfGgHh", "org-b", "Org B");
		otherRealmOrgId = insertOrganization(otherRealm.id(), "org_" + suffix + "IiJjKkLl", "org-other", "Org Other");
	}

	@AfterEach
	void tearDown() {
		if (acmeRealm != null) {
			cleanupRealm(acmeRealm.id());
			realmService.delete(acmeRealm.id());
		}
		if (otherRealm != null) {
			cleanupRealm(otherRealm.id());
			realmService.delete(otherRealm.id());
		}
	}

	private void cleanupRealm(UUID realmId) {
		jdbcClient.sql("DELETE FROM organization_domains WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :r").param("r", realmId).update();
	}

	private UUID insertOrganization(UUID realmId, String publicId, String name, String displayName) {
		UUID id = UUID.randomUUID();
		Timestamp now = Timestamp.from(Instant.now());
		jdbcClient.sql("""
				INSERT INTO organizations (
				    id, public_id, realm_id, name, display_name,
				    third_party_access_policy, per_app_access_enabled, created_at, updated_at
				)
				VALUES (:id, :publicId, :realmId, :name, :displayName, 'BLOCK', FALSE, :now, :now)
				""")
				.param("id", id)
				.param("publicId", publicId)
				.param("realmId", realmId)
				.param("name", name)
				.param("displayName", displayName)
				.param("now", now)
				.update();
		return id;
	}

	@Test
	void addVerifyDiscoverAndAntiSquattingWorkAcrossOrganizationsAndRealms() {
		OrganizationDomain pendingA = domainService.addDomain(
				acmeRealm.id(), orgAId, "  Acme.EXAMPLE. ", null, "admin", "127.0.0.1", "JUnit");
		assertThat(pendingA.domain()).isEqualTo("acme.example");
		assertThat(pendingA.status()).isEqualTo(OrganizationDomainStatus.PENDING);
		assertThat(pendingA.discoveryEnabled()).isFalse();
		assertThat(pendingA.verificationToken()).matches("^warden-site-verification=[0-9a-f]{64}$");
		assertThat(pendingA.txtRecordName()).isEqualTo("_warden-verify.acme.example");
		assertThat(pendingA.toString()).doesNotContain(pendingA.verificationToken());

		// Audit never logs raw verification token
		List<AuditLog> addedAudits = auditActionsFor(acmeRealm.id(), AuditAction.ORGANIZATION_DOMAIN_ADDED);
		assertThat(addedAudits).hasSize(1);
		assertThat(addedAudits.getFirst().details()).doesNotContain(pendingA.verificationToken());

		// Duplicate within same org rejected
		assertThatThrownBy(() -> domainService.addDomain(
				acmeRealm.id(), orgAId, "acme.example", null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(OrganizationDomainConflictException.class);

		// Anti-squatting: org B can claim the same domain while PENDING
		OrganizationDomain pendingB = domainService.addDomain(
				acmeRealm.id(), orgBId, "acme.example", null, "admin", "127.0.0.1", "JUnit");
		assertThat(pendingB.status()).isEqualTo(OrganizationDomainStatus.PENDING);
		assertThat(pendingB.verificationToken()).isNotEqualTo(pendingA.verificationToken());

		// Cannot enable discovery before verification
		assertThatThrownBy(() -> domainService.setDiscoveryEnabled(
				acmeRealm.id(), orgAId, pendingA.id(), true, null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(OrganizationValidationException.class);

		// Wrong TXT -> FAILED
		when(dnsTxtResolver.resolveTxtRecords("_warden-verify.acme.example"))
				.thenReturn(List.of("warden-site-verification=wrong"));
		OrganizationDomain failedA = domainService.verifyDomain(
				acmeRealm.id(), orgAId, pendingA.id(), null, "admin", "127.0.0.1", "JUnit");
		assertThat(failedA.status()).isEqualTo(OrganizationDomainStatus.FAILED);
		assertThat(failedA.lastCheckedAt()).isNotNull();
		assertThat(failedA.verifiedAt()).isNull();

		// Resolver runtime error -> FAILED without crashing
		doThrow(new RuntimeException("resolver timeout"))
				.when(dnsTxtResolver).resolveTxtRecords("_warden-verify.acme.example");
		OrganizationDomain failedError = domainService.verifyDomain(
				acmeRealm.id(), orgAId, pendingA.id(), null, "admin", "127.0.0.1", "JUnit");
		assertThat(failedError.status()).isEqualTo(OrganizationDomainStatus.FAILED);

		// Matching TXT for Org A -> VERIFIED
		doReturn(List.of("other-record", pendingA.txtRecordValue()))
				.when(dnsTxtResolver).resolveTxtRecords("_warden-verify.acme.example");
		OrganizationDomain verifiedA = domainService.verifyDomain(
				acmeRealm.id(), orgAId, pendingA.id(), null, "admin", "127.0.0.1", "JUnit");
		assertThat(verifiedA.status()).isEqualTo(OrganizationDomainStatus.VERIFIED);
		assertThat(verifiedA.verifiedAt()).isNotNull();
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.ORGANIZATION_DOMAIN_VERIFIED)).hasSize(1);

		// Discovery still empty until enabled
		assertThat(domainService.discoverByEmail(acmeRealm.id(), "alice@acme.example")).isEmpty();

		// Enable discovery -> discoverByEmail returns Org A in acmeRealm, empty in otherRealm
		OrganizationDomain enabledA = domainService.setDiscoveryEnabled(
				acmeRealm.id(), orgAId, pendingA.id(), true, null, "admin", "127.0.0.1", "JUnit");
		assertThat(enabledA.discoveryEnabled()).isTrue();
		assertThat(domainService.discoverByEmail(acmeRealm.id(), "Alice@ACME.example"))
				.map(Organization::id)
				.contains(orgAId);
		assertThat(domainService.discoverByEmail(otherRealm.id(), "alice@acme.example")).isEmpty();

		// Org B tries to verify same domain in same realm -> unique index conflict
		when(dnsTxtResolver.resolveTxtRecords("_warden-verify.acme.example"))
				.thenReturn(List.of(pendingB.txtRecordValue()));
		assertThatThrownBy(() -> domainService.verifyDomain(
				acmeRealm.id(), orgBId, pendingB.id(), null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(OrganizationDomainConflictException.class);

		// Different realm can independently verify the same domain
		OrganizationDomain otherPending = domainService.addDomain(
				otherRealm.id(), otherRealmOrgId, "acme.example", null, "admin", "127.0.0.1", "JUnit");
		when(dnsTxtResolver.resolveTxtRecords("_warden-verify.acme.example"))
				.thenReturn(List.of(otherPending.txtRecordValue()));
		OrganizationDomain otherVerified = domainService.verifyDomain(
				otherRealm.id(), otherRealmOrgId, otherPending.id(), null, "admin", "127.0.0.1", "JUnit");
		assertThat(otherVerified.status()).isEqualTo(OrganizationDomainStatus.VERIFIED);

		// Cross-org delete rejected
		assertThatThrownBy(() -> domainService.deleteDomain(
				acmeRealm.id(), orgBId, pendingA.id(), null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(OrganizationDomainNotFoundException.class);

		// Delete succeeds and clears discovery
		domainService.deleteDomain(
				acmeRealm.id(), orgAId, pendingA.id(), null, "admin", "127.0.0.1", "JUnit");
		assertThat(domainService.discoverByEmail(acmeRealm.id(), "alice@acme.example")).isEmpty();
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.ORGANIZATION_DOMAIN_DELETED)).hasSize(1);
	}

	@Test
	void restApiSupportsDomainLifecycleWithSingleAuditPerMutation() throws Exception {
		MockMvc apiMvc = MockMvcBuilders.standaloneSetup(domainApiController)
				.setControllerAdvice(new AdminApiExceptionHandler())
				.build();
		Authentication auth = new UsernamePasswordAuthenticationToken("client:master:admin-cli", "n/a", List.of());

		MvcResult created = apiMvc.perform(post("/api/v1/realms/{realm}/organizations/{orgId}/domains",
						acmeRealm.name(), orgAPublicId)
						.principal(auth)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"domain\":\"api-org.example\"}"))
				.andExpect(status().isCreated())
				.andExpect(header().exists("Location"))
				.andExpect(jsonPath("$.domain").value("api-org.example"))
				.andExpect(jsonPath("$.status").value("PENDING"))
				.andExpect(jsonPath("$.discoveryEnabled").value(false))
				.andExpect(jsonPath("$.txtRecordName").value("_warden-verify.api-org.example"))
				.andReturn();

		String location = created.getResponse().getHeader("Location");
		assertThat(location).isNotNull();
		String domainId = location.substring(location.lastIndexOf('/') + 1);
		OrganizationDomain stored = domainService.getById(acmeRealm.id(), orgAId, UUID.fromString(domainId));

		apiMvc.perform(get("/api/v1/realms/{realm}/organizations/{orgId}/domains",
						acmeRealm.name(), orgAPublicId))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].domain").value("api-org.example"));

		// Enabling discovery before verification -> 422
		apiMvc.perform(patch("/api/v1/realms/{realm}/organizations/{orgId}/domains/{domainId}",
						acmeRealm.name(), orgAPublicId, domainId)
						.principal(auth)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"discoveryEnabled\":true}"))
				.andExpect(status().isUnprocessableContent());

		when(dnsTxtResolver.resolveTxtRecords(anyString())).thenReturn(List.of(stored.txtRecordValue()));
		apiMvc.perform(post("/api/v1/realms/{realm}/organizations/{orgId}/domains/{domainId}/verify",
						acmeRealm.name(), orgAPublicId, domainId)
						.principal(auth))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("VERIFIED"));

		apiMvc.perform(patch("/api/v1/realms/{realm}/organizations/{orgId}/domains/{domainId}",
						acmeRealm.name(), orgAPublicId, domainId)
						.principal(auth)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"discoveryEnabled\":true}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.discoveryEnabled").value(true));

		apiMvc.perform(delete("/api/v1/realms/{realm}/organizations/{orgId}/domains/{domainId}",
						acmeRealm.name(), orgAPublicId, domainId)
						.principal(auth))
				.andExpect(status().isNoContent());

		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.ORGANIZATION_DOMAIN_ADDED)).hasSize(1);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.ORGANIZATION_DOMAIN_VERIFIED)).hasSize(1);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.ORGANIZATION_DOMAIN_UPDATED)).hasSize(1);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.ORGANIZATION_DOMAIN_DELETED)).hasSize(1);
	}

	private List<AuditLog> auditActionsFor(UUID realmId, AuditAction action) {
		return auditLogService.findPageByRealm(realmId, action.name(), 0, 50).items();
	}

}
