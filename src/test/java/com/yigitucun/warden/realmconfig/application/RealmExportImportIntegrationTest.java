package com.yigitucun.warden.realmconfig.application;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.organization.application.DnsTxtResolver;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.application.WebhookUrlValidator;
import com.yigitucun.warden.webhook.application.WebhookWithSecret;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.reset;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class RealmExportImportIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "correct-horse-battery-staple";
	private static final String CLIENT_SECRET_VALUE = "super-secret-client-value-123";
	private static final String IDP_SECRET_VALUE = "super-secret-idp-value-456";
	private static final String SMTP_PASSWORD_VALUE = "super-secret-smtp-pass-789";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmBrandingService realmBrandingService;

	@Autowired
	private RealmForwardAuthService realmForwardAuthService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	@Autowired
	private GroupService groupService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private OrganizationDomainService organizationDomainService;

	@Autowired
	private AccessRuleService accessRuleService;

	@Autowired
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Autowired
	private EmailTemplateService emailTemplateService;

	@Autowired
	private WebhookService webhookService;

	@Autowired
	private KeyEncryptionService keyEncryptionService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoSpyBean
	private WebhookUrlValidator webhookUrlValidator;

	@MockitoBean
	private DnsTxtResolver dnsTxtResolver;

	private Realm masterRealm;

	@BeforeEach
	void setUp() {
		reset(this.webhookUrlValidator, this.dnsTxtResolver);
		doAnswer(inv -> URI.create(inv.getArgument(0)))
				.when(this.webhookUrlValidator).validateAndResolve(anyString());
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(
						this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM webhook_deliveries WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_webhooks WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_access_rules WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM organization_domains WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorization_consents").update();
		this.jdbcClient.sql("DELETE FROM jwk_keys").update();
		this.oauth2ClientService.findAllByRealm(this.masterRealm.id())
				.forEach(c -> this.oauth2ClientService.delete(this.masterRealm.id(), c.id()));
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(user -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), user.id());
			this.userService.delete(this.masterRealm.id(), user.id());
		});
		this.roleRepository.deleteAll();
	}

	@Test
	void deterministicJsonAndYamlRoundTripExcludesSecretsAndRestoresAllConfig() {
		Realm source = populateRichRealm("acme-source");

		String jsonExport1 = this.realmExportService.export(source.id(), RealmExportFormat.JSON);
		String jsonExport2 = this.realmExportService.export(source.id(), RealmExportFormat.JSON);
		String yamlExport = this.realmExportService.export(source.id(), RealmExportFormat.YAML);

		// Secrets must never appear in exported JSON or YAML
		for (String exported : List.of(jsonExport1, yamlExport)) {
			assertThat(exported).doesNotContain(CLIENT_SECRET_VALUE);
			assertThat(exported).doesNotContain(IDP_SECRET_VALUE);
			assertThat(exported).doesNotContain(SMTP_PASSWORD_VALUE);
			assertThat(exported).doesNotContain("clientSecret");
			assertThat(exported).doesNotContain("password\"");
			assertThat(exported).doesNotContain("password:");
		}

		// Deterministic ordering (roles, groups, clients, idps, allowedHosts)
		assertThat(jsonExport1.indexOf("\"alpha-role\"")).isLessThan(jsonExport1.indexOf("\"zeta-role\""));
		assertThat(jsonExport1.indexOf("\"app-a\"")).isLessThan(jsonExport1.indexOf("\"device-cli\""));
		assertThat(stripExportedAt(jsonExport1)).isEqualTo(stripExportedAt(jsonExport2));

		// Retarget exported YAML to a fresh realm and provide ${ENV_VAR} placeholder for new IdP secret
		String freshYaml = yamlExport
				.replace("slug: acme-source", "slug: acme-clone")
				.replace("- alias: google", "- alias: google\n    clientSecret: \"${WARDEN_IMPORT_SECRET_IDP}\"");

		Map<String, String> cloneEnv = Map.of("WARDEN_IMPORT_SECRET_IDP", "cloned-idp-secret-xyz");
		RealmImportSummary summary = this.realmImportService.importConfig(
				freshYaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY, cloneEnv::get);

		assertThat(summary.realmSlug()).isEqualTo("acme-clone");
		assertThat(summary.createdCount()).isGreaterThan(0);
		assertThat(summary.updatedCount()).isZero();
		assertThat(summary.skippedCount()).isZero();

		Realm cloned = this.realmService.getByName("acme-clone");
		assertThat(cloned.displayName()).isEqualTo("Acme Source Corp");
		assertThat(cloned.passwordMinLength()).isEqualTo(12);
		assertThat(cloned.mfaRequired()).isTrue();
		assertThat(cloned.registrationEnabled()).isTrue();

		RealmBranding clonedBranding = this.realmBrandingService.getOrDefaults(cloned.id());
		assertThat(clonedBranding.displayName()).isEqualTo("Acme Brand");
		assertThat(clonedBranding.primaryColorLight()).isEqualTo("#2563eb");
		assertThat(clonedBranding.borderRadius()).isEqualTo("lg");

		RealmForwardAuth clonedForwardAuth = this.realmForwardAuthService.getOrDefaults(cloned.id());
		assertThat(clonedForwardAuth.enabled()).isTrue();
		assertThat(clonedForwardAuth.allowedHosts()).containsExactly("*.corp.acme.test", "app.acme.test");

		assertThat(this.roleService.findAllByRealm(cloned.id()))
				.extracting(Role::name)
				.containsExactly("alpha-role", "zeta-role");

		Group clonedGroup = this.groupService.findByName(cloned.id(), "engineering").orElseThrow();
		assertThat(this.groupService.findRoles(cloned.id(), clonedGroup.id()))
				.extracting(Role::name)
				.containsExactly("alpha-role", "zeta-role");

		OAuth2Client clonedDeviceClient = this.oauth2ClientService.findByClientId(cloned.id(), "device-cli").orElseThrow();
		assertThat(clonedDeviceClient.grantTypes()).contains(OAuth2ClientService.GRANT_TYPE_DEVICE_CODE);
		assertThat(clonedDeviceClient.includeGroupsClaim()).isTrue();

		OAuth2Client clonedConfidential = this.oauth2ClientService.findByClientId(cloned.id(), "app-a").orElseThrow();
		assertThat(clonedConfidential.clientSecretHash()).isNotBlank();
		assertThat(clonedConfidential.redirectUris()).containsExactly("https://app.acme.test/callback");

		IdentityProvider clonedIdp = this.identityProviderService.findByAlias(cloned.id(), "google").orElseThrow();
		assertThat(this.identityProviderService.decryptClientSecret(clonedIdp)).isEqualTo("cloned-idp-secret-xyz");

		RealmSmtpSettings clonedSmtp = this.realmSmtpService.findByRealmId(cloned.id()).orElseThrow();
		assertThat(clonedSmtp.host()).isEqualTo("smtp.acme.test");
		assertThat(clonedSmtp.hasPassword()).isFalse();
	}

	@Test
	void envVarResolutionWorksFailsOnMissingAndUpsertPreservesExistingSecrets() {
		String initialYaml = """
				formatVersion: 1
				realm:
				  slug: secret-realm
				  displayName: Secret Realm
				  clients:
				    - clientId: backend-api
				      clientName: Backend API
				      enabled: true
				      clientSecret: "${WARDEN_IMPORT_SECRET_BACKEND}"
				      authenticationMethods:
				        - client_secret_basic
				      grantTypes:
				        - client_credentials
				      redirectUris: []
				      postLogoutRedirectUris: []
				      scopes:
				        - api.read
				      requirePkce: false
				      requireConsent: false
				      includeGroupsClaim: false
				      accessTokenTtlSeconds: 900
				      refreshTokenTtlSeconds: 2592000
				  identityProviders:
				    - alias: github
				      preset: github
				      displayName: GitHub
				      enabled: true
				      clientId: gh-client-1
				      clientSecret: "${WARDEN_IMPORT_SECRET_GH}"
				      autoCreateUsers: true
				  smtp:
				    enabled: true
				    host: smtp.secret.test
				    port: 587
				    username: mailer
				    password: "${WARDEN_IMPORT_SECRET_SMTP}"
				    fromAddress: no-reply@secret.test
				    fromName: Secret Mailer
				    starttlsEnabled: true
				    sslEnabled: false
				""";

		// Missing env var fails loudly and rolls back cleanly
		Map<String, String> incompleteEnv = Map.of("WARDEN_IMPORT_SECRET_BACKEND", "abc");
		assertThatThrownBy(() -> this.realmImportService.importConfig(
				initialYaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY, incompleteEnv::get))
				.isInstanceOf(RealmConfigException.class)
				.hasMessageContaining("WARDEN_IMPORT_SECRET_SMTP");
		assertThat(this.realmService.findByName("secret-realm")).isEmpty();

		// Valid env vars succeed
		Map<String, String> completeEnv = Map.of(
				"WARDEN_IMPORT_SECRET_BACKEND", CLIENT_SECRET_VALUE,
				"WARDEN_IMPORT_SECRET_GH", IDP_SECRET_VALUE,
				"WARDEN_IMPORT_SECRET_SMTP", SMTP_PASSWORD_VALUE
		);
		this.realmImportService.importConfig(
				initialYaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY, completeEnv::get);

		Realm realm = this.realmService.getByName("secret-realm");
		OAuth2Client client = this.oauth2ClientService.findByClientId(realm.id(), "backend-api").orElseThrow();
		assertThat(this.oauth2ClientService.verifySecret(realm.id(), client.id(), CLIENT_SECRET_VALUE)).isTrue();
		IdentityProvider idp = this.identityProviderService.findByAlias(realm.id(), "github").orElseThrow();
		assertThat(this.identityProviderService.decryptClientSecret(idp)).isEqualTo(IDP_SECRET_VALUE);
		RealmSmtpSettings smtp = this.realmSmtpService.findByRealmId(realm.id()).orElseThrow();
		assertThat(this.realmSmtpService.decryptPassword(smtp)).contains(SMTP_PASSWORD_VALUE);

		// UPSERT with omitted secret fields updates non-secret fields and preserves all stored secrets
		String upsertWithoutSecrets = """
				formatVersion: 1
				realm:
				  slug: secret-realm
				  displayName: Secret Realm Updated
				  clients:
				    - clientId: backend-api
				      clientName: Backend API v2
				      enabled: true
				      authenticationMethods:
				        - client_secret_basic
				      grantTypes:
				        - client_credentials
				      redirectUris: []
				      postLogoutRedirectUris: []
				      scopes:
				        - api.read
				      requirePkce: false
				      requireConsent: false
				      includeGroupsClaim: false
				      accessTokenTtlSeconds: 1800
				      refreshTokenTtlSeconds: 2592000
				  identityProviders:
				    - alias: github
				      preset: github
				      displayName: GitHub Enterprise
				      enabled: true
				      clientId: gh-client-1
				      autoCreateUsers: false
				  smtp:
				    enabled: true
				    host: smtp.secret.test
				    port: 587
				    username: mailer
				    fromAddress: no-reply@secret.test
				    fromName: Secret Mailer v2
				    starttlsEnabled: true
				    sslEnabled: false
				""";

		RealmImportSummary upsertSummary = this.realmImportService.importConfig(
				upsertWithoutSecrets, RealmExportFormat.YAML, RealmImportStrategy.UPSERT);
		assertThat(upsertSummary.updatedCount()).isEqualTo(4); // realm, smtp, client, idp

		OAuth2Client updatedClient = this.oauth2ClientService.findByClientId(realm.id(), "backend-api").orElseThrow();
		assertThat(updatedClient.clientName()).isEqualTo("Backend API v2");
		assertThat(updatedClient.accessTokenTtlSeconds()).isEqualTo(1800);
		assertThat(this.oauth2ClientService.verifySecret(realm.id(), updatedClient.id(), CLIENT_SECRET_VALUE)).isTrue();

		IdentityProvider updatedIdp = this.identityProviderService.findByAlias(realm.id(), "github").orElseThrow();
		assertThat(updatedIdp.displayName()).isEqualTo("GitHub Enterprise");
		assertThat(this.identityProviderService.decryptClientSecret(updatedIdp)).isEqualTo(IDP_SECRET_VALUE);

		RealmSmtpSettings updatedSmtp = this.realmSmtpService.findByRealmId(realm.id()).orElseThrow();
		assertThat(updatedSmtp.fromName()).isEqualTo("Secret Mailer v2");
		assertThat(this.realmSmtpService.decryptPassword(updatedSmtp)).contains(SMTP_PASSWORD_VALUE);
	}

	@Test
	void skipExistingLeavesExistingEntitiesUntouchedAndInvalidPayloadRollsBackCleanly() {
		Realm realm = this.realmService.create("skip-test", "Original Name");
		this.roleService.create(realm.id(), "existing-role", "Original description");

		String updateYaml = """
				formatVersion: 1
				realm:
				  slug: skip-test
				  displayName: Overwritten Name
				  roles:
				    - name: existing-role
				      description: Overwritten description
				    - name: new-role
				      description: Newly added
				""";

		RealmImportSummary summary = this.realmImportService.importConfig(
				updateYaml, RealmExportFormat.YAML, RealmImportStrategy.SKIP_EXISTING);
		assertThat(summary.skippedCount()).isEqualTo(2); // realm + existing-role
		assertThat(summary.createdCount()).isEqualTo(1); // new-role
		assertThat(summary.updatedCount()).isZero();

		assertThat(this.realmService.getByName("skip-test").displayName()).isEqualTo("Original Name");
		assertThat(this.roleService.findByName(realm.id(), "existing-role").orElseThrow().description())
				.isEqualTo("Original description");
		assertThat(this.roleService.findByName(realm.id(), "new-role")).isPresent();

		// Unknown role reference in group must roll back entire transaction (no realm or role left behind)
		String invalidGroupRoleYaml = """
				formatVersion: 1
				realm:
				  slug: rollback-realm
				  displayName: Rollback Realm
				  roles:
				    - name: known-role
				      description: Known
				  groups:
				    - name: broken-group
				      description: Broken
				      roles:
				        - does-not-exist
				""";

		assertThatThrownBy(() -> this.realmImportService.importConfig(
				invalidGroupRoleYaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY))
				.isInstanceOf(RealmConfigException.class)
				.hasMessageContaining("does-not-exist");

		assertThat(this.realmService.findByName("rollback-realm")).isEmpty();
	}

	@Test
	void adminConsoleExportHeadersImportValidationAndAuditEntriesWork() throws Exception {
		Realm target = populateRichRealm("console-realm");
		Cookie sessionCookie = loginAsAdmin();

		// Export JSON headers & content
		MvcResult jsonResult = this.mockMvc.perform(get("/admin/realms/console-realm/export")
						.param("format", "json")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
				.andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, containsString("attachment")))
				.andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, containsString("console-realm-realm.json")))
				.andReturn();
		assertThat(jsonResult.getResponse().getContentAsString()).doesNotContain(CLIENT_SECRET_VALUE);

		// Export YAML headers
		this.mockMvc.perform(get("/admin/realms/console-realm/export")
						.param("format", "yaml")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
				.andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, containsString("console-realm-realm.yaml")));

		// Reject unsupported extension
		MockMultipartFile badExt = new MockMultipartFile(
				"file", "config.txt", "text/plain", "hello".getBytes(StandardCharsets.UTF_8));
		this.mockMvc.perform(multipart("/admin/realms/console-realm/import")
						.file(badExt)
						.param("strategy", "SKIP_EXISTING")
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString(".json, .yaml, .yml")));

		// Reject oversized upload (> 1 MiB)
		byte[] oversizedBytes = new byte[RealmConfigCodec.MAX_PAYLOAD_BYTES + 16];
		MockMultipartFile oversized = new MockMultipartFile(
				"file", "huge.json", "application/json", oversizedBytes);
		this.mockMvc.perform(multipart("/admin/realms/console-realm/import")
						.file(oversized)
						.param("strategy", "SKIP_EXISTING")
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("1 MiB")));

		// Valid YAML import via Admin Console
		String importPayload = """
				formatVersion: 1
				realm:
				  slug: console-realm
				  displayName: Console Realm
				  roles:
				    - name: imported-via-ui
				      description: Created through Admin Console import
				""";
		MockMultipartFile validFile = new MockMultipartFile(
				"file", "console-realm.yaml", "application/yaml", importPayload.getBytes(StandardCharsets.UTF_8));
		this.mockMvc.perform(multipart("/admin/realms/console-realm/import")
						.file(validFile)
						.param("strategy", "SKIP_EXISTING")
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/console-realm"));

		assertThat(this.roleService.findByName(target.id(), "imported-via-ui")).isPresent();

		// Verify REALM_EXPORTED and REALM_IMPORTED audit log entries
		List<AuditLog> exportLogs = this.auditLogService
				.findPageByRealm(target.id(), AuditAction.REALM_EXPORTED.name(), 0, 10)
				.items();
		assertThat(exportLogs).hasSizeGreaterThanOrEqualTo(2);

		List<AuditLog> importLogs = this.auditLogService
				.findPageByRealm(target.id(), AuditAction.REALM_IMPORTED.name(), 0, 10)
				.items();
		assertThat(importLogs).hasSize(1);
		assertThat(importLogs.getFirst().details()).contains("strategy=SKIP_EXISTING");
	}

	@Test
	void organizationsAndClientLoginExperienceRoundTripCleanly() {
		Realm source = this.realmService.create("org-export-src", "Org Export Source");
		Group engGroup = this.groupService.create(source.id(), "engineering", "Engineering team");
		OAuth2Client b2bApp = this.oauth2ClientService.create(
				source.id(),
				"b2b-portal",
				new OAuth2ClientSettings(
						"B2B Portal",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://portal.acme.test/cb"),
						List.of(),
						List.of("openid", "profile", "email"),
						true,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.SPA,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						ClientLoginExperience.BUSINESS_USERS,
						false,
						true
				)
		).client();
		OAuth2Client m2mClient = this.oauth2ClientService.createWithSecret(
				source.id(),
				"org-sync-m2m",
				new OAuth2ClientSettings(
						"Org Sync M2M",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						ClientLoginExperience.INDIVIDUALS,
						true,
						false
				),
				CLIENT_SECRET_VALUE
		).client();
		this.identityProviderService.create(
				source.id(),
				IdentityProviderPreset.GOOGLE,
				"google",
				"Google",
				true,
				"google-client-org",
				IDP_SECRET_VALUE,
				null, null, null, null, null,
				"openid email profile",
				null, null, null,
				true
		);

		Organization org = this.organizationService.create(source.id(), "acme", "Acme Corp");
		this.organizationService.updateBranding(source.id(), org.id(), "https://cdn.acme.test/logo.png", "#123456", "#f8fafc");
		this.organizationService.updateApplicationPolicy(source.id(), org.id(), ThirdPartyAccessPolicy.ALLOW, true);
		this.organizationService.upsertMetadata(source.id(), org.id(), "plan", "enterprise");
		OrganizationRole orgAdmin = this.organizationService.createRole(source.id(), org.id(), "org_admin", "Org Admin");
		this.organizationService.linkGroup(source.id(), org.id(), engGroup.id(), List.of(orgAdmin.id()));
		this.organizationService.addConnection(source.id(), org.id(), ClientConnectionType.PASSWORD, null, true);
		this.organizationService.addApplication(source.id(), org.id(), b2bApp.id());
		this.organizationService.grantM2mAccess(source.id(), org.id(), m2mClient.id());

		String exportedJson = this.realmExportService.export(source.id(), RealmExportFormat.JSON);
		assertThat(exportedJson)
				.contains("\"acme\"")
				.contains("\"BUSINESS_USERS\"")
				.contains("\"allowAnyOrgM2m\" : true");
		assertThat(exportedJson).doesNotContain(CLIENT_SECRET_VALUE).doesNotContain(IDP_SECRET_VALUE);

		String targetJson = exportedJson
				.replace("\"slug\" : \"org-export-src\"", "\"slug\" : \"org-export-dst\"")
				.replace("\"clientId\" : \"google-client-org\",", "\"clientId\" : \"google-client-org\",\n      \"clientSecret\" : \"${WARDEN_IMPORT_SECRET_IDP}\",");
		Map<String, String> cloneEnv = Map.of("WARDEN_IMPORT_SECRET_IDP", "cloned-org-idp-secret-xyz");
		this.realmImportService.importConfig(
				targetJson, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY, cloneEnv::get);

		Realm target = this.realmService.getByName("org-export-dst");
		OAuth2Client importedB2b = this.oauth2ClientService.findByClientId(target.id(), "b2b-portal").orElseThrow();
		assertThat(importedB2b.loginExperience()).isEqualTo(ClientLoginExperience.BUSINESS_USERS);
		assertThat(importedB2b.showOrgPrompt()).isTrue();
		assertThat(importedB2b.allowAnyOrgM2m()).isFalse();

		OAuth2Client importedM2m = this.oauth2ClientService.findByClientId(target.id(), "org-sync-m2m").orElseThrow();
		assertThat(importedM2m.allowAnyOrgM2m()).isTrue();

		Organization importedOrg = this.organizationService.findByIdentifier(target.id(), "acme").orElseThrow();
		assertThat(importedOrg.displayName()).isEqualTo("Acme Corp");
		assertThat(importedOrg.logoUrl()).isEqualTo("https://cdn.acme.test/logo.png");
		assertThat(importedOrg.primaryColor()).isEqualTo("#123456");
		assertThat(importedOrg.pageBackgroundColor()).isEqualTo("#f8fafc");
		assertThat(importedOrg.thirdPartyAccessPolicy()).isEqualTo(ThirdPartyAccessPolicy.ALLOW);
		assertThat(importedOrg.perAppAccessEnabled()).isTrue();
		assertThat(this.organizationService.findMetadataMap(target.id(), importedOrg.id()))
				.containsEntry("plan", "enterprise");
		assertThat(this.organizationService.findRoles(target.id(), importedOrg.id()))
				.extracting(OrganizationRole::name)
				.containsExactly("org_admin");
		assertThat(this.organizationService.findLinkedGroups(target.id(), importedOrg.id()))
				.hasSize(1);
		assertThat(this.organizationService.findConnections(target.id(), importedOrg.id()))
				.hasSize(1);
		assertThat(this.organizationService.getApplicationsView(target.id(), importedOrg.id()).assignedApplications())
				.hasSize(1);

		assertThat(this.organizationService.findM2mClientsView(target.id(), importedOrg.id()).clients())
				.anyMatch(item -> item.client().clientId().equals("org-sync-m2m") && item.explicitGrant());

		// Re-exporting produces identical payload (excluding timestamps/slug)
		String reexportedJson = this.realmExportService.export(target.id(), RealmExportFormat.JSON);
		assertThat(stripExportedAt(reexportedJson).replace("org-export-dst", "org-export-src"))
				.isEqualTo(stripExportedAt(exportedJson));
	}

	private Realm populateRichRealm(String slug) {
		Realm realm = this.realmService.create(slug, "Acme Source Corp");
		this.realmService.updateSecurityPolicy(
				realm.id(), 12, true, true, true, false, true, 5, 900, true);
		this.realmService.updateSelfServiceSettings(realm.id(), true, false, true);

		this.realmBrandingService.save(realm.id(), new RealmBrandingUpdate(
				"Acme Brand",
				"https://cdn.acme.test/logo.svg",
				null,
				null,
				"#2563eb",
				"#60a5fa",
				null,
				null,
				null,
				null,
				"lg",
				"https://support.acme.test",
				null,
				null,
				"Acme Inc."
		));
		this.realmForwardAuthService.save(realm.id(), true, List.of("app.acme.test", "*.corp.acme.test"));

		Role zetaRole = this.roleService.create(realm.id(), "zeta-role", "Zeta role");
		Role alphaRole = this.roleService.create(realm.id(), "alpha-role", "Alpha role");
		Group engGroup = this.groupService.create(realm.id(), "engineering", "Engineering");
		this.groupService.addRole(realm.id(), engGroup.id(), zetaRole.id());
		this.groupService.addRole(realm.id(), engGroup.id(), alphaRole.id());

		OAuth2ClientWithSecret confidential = this.oauth2ClientService.createWithSecret(
				realm.id(),
				"app-a",
				new OAuth2ClientSettings(
						"App A",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of("https://app.acme.test/callback"),
						List.of("https://app.acme.test"),
						List.of("openid", "profile", "email"),
						true,
						false,
						true,
						900,
						2_592_000
				),
				CLIENT_SECRET_VALUE
		);
		assertThat(confidential.rawClientSecret()).isEqualTo(CLIENT_SECRET_VALUE);

		this.oauth2ClientService.create(
				realm.id(),
				"device-cli",
				new OAuth2ClientSettings(
						"Device CLI",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_DEVICE_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						true,
						900,
						2_592_000
				)
		);

		this.identityProviderService.create(
				realm.id(),
				IdentityProviderPreset.GOOGLE,
				"google",
				"Google",
				true,
				"google-client-123",
				IDP_SECRET_VALUE,
				null,
				null,
				null,
				null,
				null,
				"openid email profile",
				null,
				null,
				null,
				true
		);

		this.realmSmtpService.saveSettings(
				realm.id(),
				true,
				"smtp.acme.test",
				587,
				"mailer",
				SMTP_PASSWORD_VALUE,
				"no-reply@acme.test",
				"Acme Auth",
				true,
				false
		);

		return this.realmService.getById(realm.id());
	}

	@Test
	void httpApiAndAdminUiImportsRejectSecretPlaceholdersWithoutResolvingEnvVars() throws Exception {
		Realm target = this.realmService.create("placeholder-reject", "Placeholder Reject");
		Cookie adminCookie = loginAsAdmin();

		com.yigitucun.warden.client.application.OAuth2ClientWithSecret apiClient = this.oauth2ClientService.create(
				this.masterRealm.id(),
				"import-api-admin",
				new OAuth2ClientSettings(
						"Import API Admin",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(com.yigitucun.warden.api.security.AdminApiScopes.READ,
								com.yigitucun.warden.api.security.AdminApiScopes.WRITE),
						false,
						false,
						900,
						3600
				)
		);
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/master/oauth2/token")
						.with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic(
								"import-api-admin", apiClient.rawClientSecret()))
						.contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", com.yigitucun.warden.api.security.AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		String bearer = new tools.jackson.databind.json.JsonMapper()
				.readTree(tokenResult.getResponse().getContentAsString())
				.get("access_token").asString();

		for (String varName : List.of("WARDEN_SECURITY_MASTER_KEY", "PATH", "WARDEN_IMPORT_SECRET_IDP")) {
			String payload = """
					formatVersion: 1
					realm:
					  slug: placeholder-reject
					  displayName: Placeholder Reject
					  identityProviders:
					    - alias: github
					      preset: github
					      displayName: GitHub
					      enabled: true
					      clientId: gh-test
					      clientSecret: "${%s}"
					      autoCreateUsers: true
					""".formatted(varName);

			// REST API import MUST reject placeholders without resolving env vars
			this.mockMvc.perform(post("/api/v1/realms/placeholder-reject/import")
							.param("strategy", "UPSERT")
							.header(HttpHeaders.AUTHORIZATION, "Bearer " + bearer)
							.contentType("application/yaml")
							.content(payload.getBytes(StandardCharsets.UTF_8)))
					.andExpect(status().isBadRequest())
					.andExpect(content().string(containsString("not allowed")));

			// Admin UI import MUST reject placeholders without resolving env vars
			MockMultipartFile file = new MockMultipartFile(
					"file", "import.yaml", "application/yaml", payload.getBytes(StandardCharsets.UTF_8));
			this.mockMvc.perform(multipart("/admin/realms/placeholder-reject/import")
							.file(file)
							.param("strategy", "UPSERT")
							.cookie(adminCookie)
							.with(csrf()))
					.andExpect(status().isUnprocessableContent())
					.andExpect(content().string(containsString("not allowed")));
		}

		assertThat(this.identityProviderService.findByAlias(target.id(), "github")).isEmpty();
	}

	@Test
	void startupImportRejectsNonAllowlistedEnvVarPlaceholders() {
		Map<String, String> env = Map.of(
				"WARDEN_SECURITY_MASTER_KEY", "super-secret-master-key-DO-NOT-EXFILTRATE",
				"IMPORT_IDP_SECRET", "non-prefixed-secret",
				"WARDEN_IMPORT_SECRET_IDP", "allowed-prefixed-secret"
		);

		for (String forbiddenVar : List.of("WARDEN_SECURITY_MASTER_KEY", "IMPORT_IDP_SECRET")) {
			String yaml = """
					formatVersion: 1
					realm:
					  slug: startup-forbidden
					  displayName: Startup Forbidden
					  identityProviders:
					    - alias: github
					      preset: github
					      displayName: GitHub
					      enabled: true
					      clientId: gh-1
					      clientSecret: "${%s}"
					      autoCreateUsers: true
					""".formatted(forbiddenVar);

			assertThatThrownBy(() -> this.realmImportService.importConfig(
					yaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY, env::get))
					.isInstanceOf(RealmConfigException.class)
					.hasMessageContaining("WARDEN_IMPORT_SECRET_");
			assertThat(this.realmService.findByName("startup-forbidden")).isEmpty();
		}

		String allowedYaml = """
				formatVersion: 1
				realm:
				  slug: startup-allowed
				  displayName: Startup Allowed
				  identityProviders:
				    - alias: github
				      preset: github
				      displayName: GitHub
				      enabled: true
				      clientId: gh-1
				      clientSecret: "${WARDEN_IMPORT_SECRET_IDP}"
				      autoCreateUsers: true
				""";
		this.realmImportService.importConfig(
				allowedYaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY, env::get);
		Realm allowed = this.realmService.getByName("startup-allowed");
		IdentityProvider idp = this.identityProviderService.findByAlias(allowed.id(), "github").orElseThrow();
		assertThat(this.identityProviderService.decryptClientSecret(idp)).isEqualTo("allowed-prefixed-secret");
	}

	@Test
	void untouchedRealmOmitsAttackProtectionAndAllFiveNewDomainsRoundTripSafely() {
		// 1. Untouched realm omits attackProtection, accessRules, emailTemplates, webhooks
		Realm untouched = this.realmService.create("untouched-ap", "Untouched AP");
		RealmConfigDocument untouchedDoc = this.realmExportService.exportDocument(untouched.id());
		assertThat(untouchedDoc.realm().attackProtection()).isNull();
		assertThat(untouchedDoc.realm().botDetection()).isNull();
		assertThat(untouchedDoc.realm().accessRules()).isEmpty();
		assertThat(untouchedDoc.realm().emailTemplates()).isEmpty();
		assertThat(untouchedDoc.realm().webhooks()).isEmpty();

		// 2. Populate all 5 new domains on source realm
		Realm source = this.realmService.create("cluster2-src", "Cluster 2 Source");
		OAuth2Client appClient = this.oauth2ClientService.create(
				source.id(),
				"c2-app",
				new OAuth2ClientSettings(
						"C2 App",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.c2.test/callback"),
						List.of(),
						List.of("openid", "email"),
						true,
						false,
						900,
						3600
				)
		).client();
		assertThat(appClient.clientId()).isEqualTo("c2-app");

		Organization org = this.organizationService.create(source.id(), "c2-org", "C2 Org");
		OrganizationDomain srcDomain = this.organizationDomainService.addDomain(
				source.id(), org.id(), "corp.c2.test", null, "admin", "127.0.0.1", "JUnit");
		doAnswer(inv -> List.of(srcDomain.txtRecordValue()))
				.when(this.dnsTxtResolver).resolveTxtRecords(srcDomain.txtRecordName());
		OrganizationDomain verifiedDomain = this.organizationDomainService.verifyDomain(
				source.id(), org.id(), srcDomain.id(), null, "admin", "127.0.0.1", "JUnit");
		assertThat(verifiedDomain.status()).isEqualTo(OrganizationDomainStatus.VERIFIED);
		this.organizationDomainService.setDiscoveryEnabled(
				source.id(), org.id(), verifiedDomain.id(), true, null, "admin", "127.0.0.1", "JUnit");

		this.accessRuleService.create(
				source.id(), AccessRuleType.ALLOW, AccessRuleMatchType.DOMAIN, "c2.test", "Partner domain",
				null, "admin", "127.0.0.1", "JUnit", false);
		this.accessRuleService.create(
				source.id(), AccessRuleType.BLOCK, AccessRuleMatchType.EMAIL, "blocked@c2.test", "Abuse",
				null, "admin", "127.0.0.1", "JUnit", false);

		String botSecret = "turnstile-secret-do-not-export";
		this.attackProtectionSettingsService.updateBruteForce(
				source.id(), true, true, 8, 600, 1200, "203.0.113.10");
		this.attackProtectionSettingsService.updateIpThrottling(
				source.id(), true, IpThrottleMode.MONITORING, true, 15, 30, 300, 1800, "198.51.100.0/24");
		this.attackProtectionSettingsService.updateHibp(
				source.id(), true, HibpAction.BLOCK, true, true, false, 3500, false);
		this.attackProtectionSettingsService.updateBotDetection(
				source.id(), true, BotDetectionProvider.TURNSTILE, "site-key-c2", botSecret, false,
				"192.0.2.1", TurnstilePolicy.ALWAYS, TurnstilePolicy.AFTER_FAILURES, TurnstilePolicy.NEVER,
				4, false, 50_000, 300);
		this.attackProtectionSettingsService.updateSignupProtection(source.id(), true, true, true);

		// Customized template exceeding old 65_536 char limit (tests MAX_STRING_LENGTH = 131_072) + client redirect origin
		String largeHtml = "<html><body><p>Custom C2</p><a href=\"{{ url }}\">Verify</a><p>"
				+ "x".repeat(66_000) + "</p></body></html>";
		this.emailTemplateService.updateTemplate(
				source.id(),
				EmailTemplateKey.VERIFICATION_EMAIL,
				true,
				"Security <security@c2.test>",
				"Custom Verify {{ realm.name }}",
				largeHtml,
				"Verify at {{ url }}",
				"https://app.c2.test/verified",
				7200
		);

		WebhookWithSecret createdWebhook = this.webhookService.create(
				source.id(), "audit-hook", "https://hooks.c2.test/events", true, List.of("USER_CREATED", "LOGIN_SUCCESS"));

		// Export must redact all secrets & verification tokens and omit factory-default email templates
		String exportedJson = this.realmExportService.export(source.id(), RealmExportFormat.JSON);
		assertThat(exportedJson)
				.doesNotContain(botSecret)
				.doesNotContain(createdWebhook.rawSecret())
				.doesNotContain(srcDomain.verificationToken())
				.doesNotContain("verificationToken")
				.doesNotContain("\"VERIFIED\"")
				.contains("\"attackProtection\"")
				.contains("\"accessRules\"")
				.contains("\"emailTemplates\"")
				.contains("\"VERIFICATION_EMAIL\"")
				.doesNotContain("\"WELCOME_EMAIL\"")
				.contains("\"webhooks\"")
				.contains("\"audit-hook\"");

		// Reject both legacy botDetection and attackProtection.botDetection simultaneously
		String dualBotYaml = """
				formatVersion: 1
				realm:
				  slug: dual-bot-invalid
				  botDetection:
				    enabled: false
				    provider: ALTCHA
				    failureThreshold: 3
				    failOpen: true
				  attackProtection:
				    botDetection:
				      enabled: false
				      provider: ALTCHA
				      failureThreshold: 3
				      failOpen: true
				""";
		assertThatThrownBy(() -> this.realmImportService.importConfig(
				dualBotYaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY))
				.isInstanceOf(RealmConfigException.class)
				.hasMessageContaining("both");

		// Import into fresh target realm with startup env placeholders for bot & webhook secrets
		String targetJson = exportedJson
				.replace("\"slug\" : \"cluster2-src\"", "\"slug\" : \"cluster2-dst\"")
				.replace("\"siteKey\" : \"site-key-c2\",",
						"\"siteKey\" : \"site-key-c2\",\n        \"secretKey\" : \"${WARDEN_IMPORT_SECRET_BOT}\",")
				.replace("\"targetUrl\" : \"https://hooks.c2.test/events\",",
						"\"targetUrl\" : \"https://hooks.c2.test/events\",\n      \"secret\" : \"${WARDEN_IMPORT_SECRET_WH}\",");
		Map<String, String> env = Map.of(
				"WARDEN_IMPORT_SECRET_BOT", "imported-bot-secret-xyz",
				"WARDEN_IMPORT_SECRET_WH", "whsec_imported_webhook_secret_xyz"
		);
		this.realmImportService.importConfig(
				targetJson, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY, env::get);

		Realm target = this.realmService.getByName("cluster2-dst");

		// Organization domain ALWAYS starts PENDING with discoveryEnabled=false and a fresh verification token
		Organization importedOrg = this.organizationService.findByIdentifier(target.id(), "c2-org").orElseThrow();
		List<OrganizationDomain> importedDomains = this.organizationDomainService.findAllByOrganization(target.id(), importedOrg.id());
		assertThat(importedDomains).hasSize(1);
		assertThat(importedDomains.getFirst().domain()).isEqualTo("corp.c2.test");
		assertThat(importedDomains.getFirst().status()).isEqualTo(OrganizationDomainStatus.PENDING);
		assertThat(importedDomains.getFirst().discoveryEnabled()).isFalse();
		assertThat(importedDomains.getFirst().verificationToken()).isNotEqualTo(srcDomain.verificationToken());

		// Access rules restored
		List<RealmAccessRule> importedRules = this.accessRuleService.listByRealm(target.id(), null, null);
		assertThat(importedRules).hasSize(2);
		assertThat(importedRules).anyMatch(r -> r.ruleType() == AccessRuleType.ALLOW && r.value().equals("c2.test")
				&& "Partner domain".equals(r.reason()));
		assertThat(importedRules).anyMatch(r -> r.ruleType() == AccessRuleType.BLOCK && r.value().equals("blocked@c2.test")
				&& "Abuse".equals(r.reason()));

		// Full attack protection restored
		RealmAttackProtection ap = this.attackProtectionSettingsService.getOrDefaults(target.id());
		assertThat(ap.bruteForceUseCustom()).isTrue();
		assertThat(ap.maxFailedAttempts()).isEqualTo(8);
		assertThat(ap.bruteForceAllowlist()).isEqualTo("203.0.113.10");
		assertThat(ap.ipThrottleMode()).isEqualTo(IpThrottleMode.MONITORING);
		assertThat(ap.ipDistinctUsernamesThreshold()).isEqualTo(15);
		assertThat(ap.hibpEnabled()).isTrue();
		assertThat(ap.hibpAction()).isEqualTo(HibpAction.BLOCK);
		assertThat(ap.hibpTimeoutMs()).isEqualTo(3500);
		assertThat(ap.turnstileEnabled()).isTrue();
		assertThat(ap.turnstileSiteKey()).isEqualTo("site-key-c2");
		assertThat(this.attackProtectionSettingsService.decryptTurnstileSecret(ap))
				.contains("imported-bot-secret-xyz");
		assertThat(ap.blockDisposableEmails()).isTrue();
		assertThat(ap.blockEmailSubaddresses()).isTrue();
		assertThat(ap.preventUserEnumeration()).isTrue();

		// Customized large email template restored (with redirectUrl validated against newly imported client)
		RealmEmailTemplate importedTemplate = this.emailTemplateService.getOrDefault(
				target.id(), EmailTemplateKey.VERIFICATION_EMAIL);
		assertThat(importedTemplate.subject()).isEqualTo("Custom Verify {{ realm.name }}");
		assertThat(importedTemplate.redirectUrl()).isEqualTo("https://app.c2.test/verified");
		assertThat(importedTemplate.urlLifetimeSeconds()).isEqualTo(7200);
		assertThat(importedTemplate.bodyHtml()).hasSize(largeHtml.length());

		// Webhook restored with startup secret
		List<RealmWebhook> importedWebhooks = this.webhookService.findAllByRealm(target.id());
		assertThat(importedWebhooks).hasSize(1);
		RealmWebhook importedHook = importedWebhooks.getFirst();
		assertThat(importedHook.name()).isEqualTo("audit-hook");
		assertThat(importedHook.eventTypes()).containsExactlyInAnyOrder("USER_CREATED", "LOGIN_SUCCESS");
		assertThat(this.keyEncryptionService.decrypt(
				importedHook.secretEncrypted(),
				EncryptionContext.webhookSecret(target.id(), importedHook.id())))
				.isEqualTo("whsec_imported_webhook_secret_xyz");

		// SKIP_EXISTING leaves existing rules, templates, attackProtection, and webhooks untouched
		String skipYaml = """
				formatVersion: 1
				realm:
				  slug: cluster2-dst
				  accessRules:
				    - ruleType: ALLOW
				      matchType: DOMAIN
				      value: c2.test
				      reason: Should not overwrite
				  emailTemplates:
				    - templateKey: VERIFICATION_EMAIL
				      subject: Should not overwrite
				  attackProtection:
				    signupProtection:
				      blockDisposableEmails: false
				      blockEmailSubaddresses: false
				      preventUserEnumeration: false
				  webhooks:
				    - name: audit-hook
				      targetUrl: https://other.c2.test/events
				      enabled: false
				      eventTypes:
				        - USER_DELETED
				""";
		this.realmImportService.importConfig(skipYaml, RealmExportFormat.YAML, RealmImportStrategy.SKIP_EXISTING);
		assertThat(this.accessRuleService.listByRealm(target.id(), AccessRuleType.ALLOW, AccessRuleMatchType.DOMAIN)
				.getFirst().reason()).isEqualTo("Partner domain");
		assertThat(this.emailTemplateService.getOrDefault(target.id(), EmailTemplateKey.VERIFICATION_EMAIL).subject())
				.isEqualTo("Custom Verify {{ realm.name }}");
		assertThat(this.attackProtectionSettingsService.getOrDefaults(target.id()).blockDisposableEmails()).isTrue();
		assertThat(this.webhookService.findAllByRealm(target.id()).getFirst().targetUrl())
				.isEqualTo("https://hooks.c2.test/events");

		// UPSERT updates reason, webhook targetUrl (preserving secret when omitted), and email template
		String upsertYaml = """
				formatVersion: 1
				realm:
				  slug: cluster2-dst
				  accessRules:
				    - ruleType: ALLOW
				      matchType: DOMAIN
				      value: c2.test
				      reason: Updated partner domain
				  emailTemplates:
				    - templateKey: VERIFICATION_EMAIL
				      subject: Updated Verify {{ realm.name }}
				  webhooks:
				    - name: audit-hook
				      targetUrl: https://hooks-v2.c2.test/events
				      enabled: true
				      eventTypes:
				        - USER_CREATED
				""";
		this.realmImportService.importConfig(upsertYaml, RealmExportFormat.YAML, RealmImportStrategy.UPSERT);
		assertThat(this.accessRuleService.listByRealm(target.id(), AccessRuleType.ALLOW, AccessRuleMatchType.DOMAIN)
				.getFirst().reason()).isEqualTo("Updated partner domain");
		assertThat(this.emailTemplateService.getOrDefault(target.id(), EmailTemplateKey.VERIFICATION_EMAIL).subject())
				.isEqualTo("Updated Verify {{ realm.name }}");
		RealmWebhook upsertedHook = this.webhookService.findAllByRealm(target.id()).getFirst();
		assertThat(upsertedHook.targetUrl()).isEqualTo("https://hooks-v2.c2.test/events");
		assertThat(this.keyEncryptionService.decrypt(
				upsertedHook.secretEncrypted(),
				EncryptionContext.webhookSecret(target.id(), upsertedHook.id())))
				.isEqualTo("whsec_imported_webhook_secret_xyz");

		// HTTP/UI (no env resolver) MUST reject ${...} placeholders in webhook and botDetection secrets
		String webhookPlaceholderYaml = """
				formatVersion: 1
				realm:
				  slug: cluster2-dst
				  webhooks:
				    - name: placeholder-hook
				      targetUrl: https://hooks.c2.test/placeholder
				      enabled: true
				      eventTypes:
				        - USER_CREATED
				      secret: "${WARDEN_IMPORT_SECRET_WH}"
				""";
		assertThatThrownBy(() -> this.realmImportService.importConfig(
				webhookPlaceholderYaml, RealmExportFormat.YAML, RealmImportStrategy.UPSERT))
				.isInstanceOf(RealmConfigException.class)
				.hasMessageContaining("not allowed");

		String botPlaceholderYaml = """
				formatVersion: 1
				realm:
				  slug: cluster2-dst
				  attackProtection:
				    botDetection:
				      enabled: true
				      provider: TURNSTILE
				      siteKey: site-key-c2
				      secretKey: "${WARDEN_IMPORT_SECRET_BOT}"
				      failureThreshold: 3
				      failOpen: true
				""";
		assertThatThrownBy(() -> this.realmImportService.importConfig(
				botPlaceholderYaml, RealmExportFormat.YAML, RealmImportStrategy.UPSERT))
				.isInstanceOf(RealmConfigException.class)
				.hasMessageContaining("not allowed");
	}

	private Cookie loginAsAdmin() throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/login")
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static String stripExportedAt(String json) {
		return json.replaceAll("\"exportedAt\"\\s*:\\s*\"[^\"]+\"", "\"exportedAt\":\"<ts>\"");
	}

}
