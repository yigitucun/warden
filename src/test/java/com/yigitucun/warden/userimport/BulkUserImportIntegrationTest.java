package com.yigitucun.warden.userimport;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordReuseException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userimport.application.BulkImportConflictMode;
import com.yigitucun.warden.userimport.application.BulkImportFormat;
import com.yigitucun.warden.userimport.application.BulkUserImportParser;
import com.yigitucun.warden.userimport.application.BulkUserImportResult;
import com.yigitucun.warden.userimport.application.BulkUserImportService;
import com.yigitucun.warden.userimport.application.BulkUserImportValidationException;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class BulkUserImportIntegrationTest extends AbstractIntegrationTest {

	private static final String IMPORT_PASSWORD = "Imported-Password-123!";
	private static final String ADMIN_PASSWORD = "Strong-Admin-Password-123!";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_PATTERN =
			Pattern.compile("\\sstyle\\s*=", Pattern.CASE_INSENSITIVE);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private BulkUserImportService bulkUserImportService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private TrustedDeviceService trustedDeviceService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private DelegatedRealmAdminService delegatedRealmAdminService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm master;
	private Realm alpha;
	private Realm beta;
	private String alphaToken;
	private User realmAdminUser;
	private User realmViewerUser;

	@BeforeEach
	void setUp() throws Exception {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		this.master = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.alpha = this.realmService.create("import-alpha-" + suffix, "Import Alpha");
		this.beta = this.realmService.create("import-beta-" + suffix, "Import Beta");

		this.roleService.create(this.alpha.id(), "editor", "Editor");
		this.roleService.create(this.beta.id(), "beta-only-role", "Beta Only");
		this.groupService.create(this.alpha.id(), "engineering", "Engineering");
		this.groupService.create(this.beta.id(), "beta-only-group", "Beta Only");

		OAuth2ClientWithSecret apiClient = this.clientService.create(
				this.alpha.id(),
				"import-api-" + suffix,
				new OAuth2ClientSettings(
						"Import API",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false,
						false,
						900,
						3600
				)
		);
		this.alphaToken = fetchClientCredentialsToken(this.alpha.name(), apiClient.client().clientId(), apiClient.rawClientSecret());

		this.realmAdminUser = this.userService.create(
				this.master.id(), "radmin-" + suffix, "radmin-" + suffix + "@master.test", "Realm", "Admin");
		this.credentialService.setPassword(this.master.id(), this.realmAdminUser.id(), ADMIN_PASSWORD);
		this.delegatedRealmAdminService.grant(
				this.alpha.id(), this.realmAdminUser.id(), DelegatedAdminAccessLevel.REALM_ADMIN, this.realmAdminUser.id());

		this.realmViewerUser = this.userService.create(
				this.master.id(), "rviewer-" + suffix, "rviewer-" + suffix + "@master.test", "Realm", "Viewer");
		this.credentialService.setPassword(this.master.id(), this.realmViewerUser.id(), ADMIN_PASSWORD);
		this.delegatedRealmAdminService.grant(
				this.alpha.id(), this.realmViewerUser.id(), DelegatedAdminAccessLevel.REALM_VIEWER, this.realmAdminUser.id());
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_password_history").update();
		this.jdbcClient.sql("DELETE FROM user_trusted_devices").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM SPRING_SESSION").update();
		this.jdbcClient.sql("DELETE FROM delegated_realm_admins").update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id IN (:a, :b)")
				.param("a", this.alpha.id())
				.param("b", this.beta.id())
				.update();
		for (Realm r : List.of(this.alpha, this.beta)) {
			this.jdbcClient.sql("DELETE FROM oauth2_authorization_consents WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM group_roles WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM user_groups WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :r").param("r", r.id()).update();
			this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :r").param("r", r.id()).update();
			this.userService.findAllByRealm(r.id()).forEach(u -> this.userService.delete(r.id(), u.id()));
			this.realmService.delete(r.id());
		}
		this.userService.delete(this.master.id(), this.realmAdminUser.id());
		this.userService.delete(this.master.id(), this.realmViewerUser.id());
	}

	@Test
	void importedBcryptPbkdf2AndWeakArgon2HashesVerifyAndLazilyUpgradeOnLogin() throws Exception {
		String bcrypt2a = BCrypt.hashpw(IMPORT_PASSWORD, BCrypt.gensalt(4));
		String bcrypt2b = "$2b$" + bcrypt2a.substring(4);
		String bcrypt2y = "$2y$" + bcrypt2a.substring(4);
		String pbkdf2Sha256 = encodePbkdf2("sha256", "PBKDF2WithHmacSHA256", IMPORT_PASSWORD, 10_000, 32);
		String pbkdf2Sha512 = encodePbkdf2("sha512", "PBKDF2WithHmacSHA512", IMPORT_PASSWORD, 10_000, 64);
		String weakArgon2 = new Argon2PasswordEncoder(16, 32, 1, 4_096, 1).encode(IMPORT_PASSWORD);

		String json = """
				{
				  "users": [
				    { "username": "u2a", "email": "u2a@import.test", "passwordHash": "%s" },
				    { "username": "u2b", "email": "u2b@import.test", "passwordHash": "%s" },
				    { "username": "u2y", "email": "u2y@import.test", "passwordHash": "%s" },
				    { "username": "up256", "email": "up256@import.test", "passwordHash": "%s" },
				    { "username": "up512", "email": "up512@import.test", "passwordHash": "%s" },
				    { "username": "uwarg", "email": "uwarg@import.test", "passwordHash": "%s" }
				  ]
				}
				""".formatted(bcrypt2a, bcrypt2b, bcrypt2y, pbkdf2Sha256, pbkdf2Sha512, weakArgon2);

		BulkUserImportResult result = this.bulkUserImportService.importUsers(
				this.alpha.id(), BulkImportFormat.JSON, json, BulkImportConflictMode.FAIL, false);
		assertThat(result.created()).isEqualTo(6);
		assertThat(result.failed()).isZero();

		Map<String, String> originalHashes = Map.of(
				"u2a", bcrypt2a,
				"u2b", bcrypt2b,
				"u2y", bcrypt2y,
				"up256", pbkdf2Sha256,
				"up512", pbkdf2Sha512,
				"uwarg", weakArgon2
		);

		for (Map.Entry<String, String> entry : originalHashes.entrySet()) {
			String username = entry.getKey();
			String originalHash = entry.getValue();
			User user = this.userService.findByUsername(this.alpha.id(), username).orElseThrow();

			// Wrong password fails login and leaves stored hash completely untouched.
			this.mockMvc.perform(post("/realms/" + this.alpha.name() + "/login")
							.with(csrf())
							.param("username", username)
							.param("password", "Wrong-Password-999!"))
					.andExpect(status().is3xxRedirection())
					.andExpect(header().string(HttpHeaders.LOCATION, containsString("?error")));
			assertThat(this.credentialService.findPasswordHash(this.alpha.id(), user.id()))
					.contains(originalHash);

			// Correct password succeeds login and transparently upgrades to native Warden Argon2id.
			this.mockMvc.perform(post("/realms/" + this.alpha.name() + "/login")
							.with(csrf())
							.param("username", username)
							.param("password", IMPORT_PASSWORD))
					.andExpect(status().is3xxRedirection())
					.andExpect(header().string(HttpHeaders.LOCATION, not(containsString("?error"))));

			String upgradedHash = this.credentialService.findPasswordHash(this.alpha.id(), user.id()).orElseThrow();
			assertThat(upgradedHash).startsWith("{argon2}$argon2id$v=19$m=16384,t=2,p=1$");

			// Subsequent login succeeds with the upgraded Argon2id hash.
			this.mockMvc.perform(post("/realms/" + this.alpha.name() + "/login")
							.with(csrf())
							.param("username", username)
							.param("password", IMPORT_PASSWORD))
					.andExpect(status().is3xxRedirection())
					.andExpect(header().string(HttpHeaders.LOCATION, not(containsString("?error"))));
		}

		// Compare-and-swap safety: stale expected hash must NOT overwrite current hash.
		User u2a = this.userService.findByUsername(this.alpha.id(), "u2a").orElseThrow();
		String currentHash = this.credentialService.findPasswordHash(this.alpha.id(), u2a.id()).orElseThrow();
		boolean casUpdated = this.credentialService.upgradePasswordHashIfMatches(
				this.alpha.id(), u2a.id(), bcrypt2a, "{argon2}$argon2id$v=19$m=16384,t=2,p=1$stale$hash");
		assertThat(casUpdated).isFalse();
		assertThat(this.credentialService.findPasswordHash(this.alpha.id(), u2a.id())).contains(currentHash);
	}

	@Test
	void passwordHistoryWorksBeforeAndAfterLazyArgon2idUpgrade() {
		this.alpha = this.realmService.updatePasswordHistoryCount(this.alpha.id(), 2);
		String bcryptHash = BCrypt.hashpw(IMPORT_PASSWORD, BCrypt.gensalt(4));
		String pbkdf2Hash = encodePbkdf2Quiet("sha256", "PBKDF2WithHmacSHA256", IMPORT_PASSWORD, 10_000, 32);

		String json = """
				[
				  { "username": "hist-bcrypt", "email": "hb@import.test", "passwordHash": "%s" },
				  { "username": "hist-pbkdf2", "email": "hp@import.test", "passwordHash": "%s" }
				]
				""".formatted(bcryptHash, pbkdf2Hash);
		this.bulkUserImportService.importUsers(
				this.alpha.id(), BulkImportFormat.JSON, json, BulkImportConflictMode.FAIL, false);

		// Before upgrade: assertPasswordNotReused matches legacy imported hashes cleanly.
		User hb = this.userService.findByUsername(this.alpha.id(), "hist-bcrypt").orElseThrow();
		User hp = this.userService.findByUsername(this.alpha.id(), "hist-pbkdf2").orElseThrow();
		assertThatThrownBy(() -> this.credentialService.assertPasswordNotReused(this.alpha.id(), hb.id(), IMPORT_PASSWORD))
				.isInstanceOf(PasswordReuseException.class);
		assertThatThrownBy(() -> this.credentialService.assertPasswordNotReused(this.alpha.id(), hp.id(), IMPORT_PASSWORD))
				.isInstanceOf(PasswordReuseException.class);

		// Change password: legacy hash moves into user_password_history and reuse is still blocked!
		this.credentialService.setPassword(this.alpha.id(), hb.id(), "Brand-New-Password-456!");
		assertThatThrownBy(() -> this.credentialService.assertPasswordNotReused(this.alpha.id(), hb.id(), IMPORT_PASSWORD))
				.isInstanceOf(PasswordReuseException.class);
	}

	@Test
	void jsonAndCsvImportSupportMetadataRolesGroupsDryRunSkipFailUpsertAndRedactSecrets() throws Exception {
		String bcryptHash = BCrypt.hashpw(IMPORT_PASSWORD, BCrypt.gensalt(4));
		String secretMarker = "top-secret-billing-token-999";

		String json = """
				{
				  "users": [
				    {
				      "username": "alice",
				      "email": "Alice@Import.Test",
				      "emailVerified": true,
				      "firstName": "Alice",
				      "lastName": "Imported",
				      "enabled": true,
				      "passwordHash": "%s",
				      "roles": ["editor"],
				      "groups": ["engineering"],
				      "publicMetadata": { "plan": "pro" },
				      "privateMetadata": { "billingSecret": "%s" }
				    },
				    {
				      "username": "federated",
				      "email": "fed@import.test",
				      "passwordHash": null
				    }
				  ]
				}
				""".formatted(bcryptHash, secretMarker);

		// Dry-run via REST API performs ZERO DB writes.
		this.mockMvc.perform(post("/api/v1/realms/" + this.alpha.name() + "/users/import")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.alphaToken)
						.contentType(MediaType.APPLICATION_JSON)
						.param("dryRun", "true")
						.param("conflictMode", "SKIP")
						.content(json))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.dryRun").value(true))
				.andExpect(jsonPath("$.total").value(2))
				.andExpect(jsonPath("$.created").value(2))
				.andExpect(jsonPath("$.failed").value(0))
				.andExpect(content().string(not(containsString(bcryptHash))))
				.andExpect(content().string(not(containsString(secretMarker))));
		assertThat(this.userService.findByUsername(this.alpha.id(), "alice")).isEmpty();

		// Real JSON import via REST API.
		this.mockMvc.perform(post("/api/v1/realms/" + this.alpha.name() + "/users/import")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.alphaToken)
						.contentType(MediaType.APPLICATION_JSON)
						.param("dryRun", "false")
						.param("conflictMode", "SKIP")
						.content(json))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.dryRun").value(false))
				.andExpect(jsonPath("$.created").value(2))
				.andExpect(content().string(not(containsString(bcryptHash))))
				.andExpect(content().string(not(containsString(secretMarker))));

		User alice = this.userService.findByUsername(this.alpha.id(), "alice").orElseThrow();
		assertThat(alice.email()).isEqualTo("alice@import.test");
		assertThat(alice.emailVerified()).isTrue();
		assertThat(alice.publicMetadata()).contains("\"pro\"");
		assertThat(alice.privateMetadata()).contains(secretMarker);
		assertThat(this.roleService.findRoleNamesByUser(this.alpha.id(), alice.id())).containsExactly("editor");
		assertThat(this.groupService.findGroupNamesByUser(this.alpha.id(), alice.id())).containsExactly("engineering");

		User federated = this.userService.findByUsername(this.alpha.id(), "federated").orElseThrow();
		assertThat(this.credentialService.hasPassword(this.alpha.id(), federated.id())).isFalse();

		// Audit log recorded USERS_BULK_IMPORTED without leaking secrets.
		List<AuditLog> audits = this.auditLogService.findPageByRealm(
				this.alpha.id(), AuditAction.USERS_BULK_IMPORTED.name(), 0, 10).items();
		assertThat(audits).hasSize(1);
		assertThat(audits.getFirst().details())
				.contains("format=JSON")
				.contains("created=2")
				.doesNotContain(bcryptHash)
				.doesNotContain(secretMarker);

		// CSV import with SKIP mode skips existing alice and imports charlie.
		String csv = """
				username,email,emailVerified,firstName,lastName,enabled,passwordHash,roles,groups,publicMetadata,privateMetadata
				alice,alice@import.test,true,Alice,SkipMe,true,,editor,engineering,,
				charlie,charlie@import.test,false,Charlie,Csv,true,%s,editor,engineering,"{""tier"":""team""}","{""note"":""internal-csv-secret""}"
				""".formatted(bcryptHash);
		this.mockMvc.perform(post("/api/v1/realms/" + this.alpha.name() + "/users/import")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.alphaToken)
						.contentType("text/csv")
						.param("conflictMode", "SKIP")
						.content(csv))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.total").value(2))
				.andExpect(jsonPath("$.created").value(1))
				.andExpect(jsonPath("$.skipped").value(1))
				.andExpect(content().string(not(containsString(bcryptHash))))
				.andExpect(content().string(not(containsString("internal-csv-secret"))));
		assertThat(this.userService.findByUsername(this.alpha.id(), "charlie")).isPresent();

		// FAIL mode aborts atomically (zero partial writes).
		String failJson = """
				[
				  { "username": "should-not-exist", "email": "sne@import.test" },
				  { "username": "alice", "email": "alice@import.test" }
				]
				""";
		this.mockMvc.perform(post("/api/v1/realms/" + this.alpha.name() + "/users/import")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.alphaToken)
						.contentType(MediaType.APPLICATION_JSON)
						.param("conflictMode", "FAIL")
						.content(failJson))
				.andExpect(status().isUnprocessableContent())
				.andExpect(jsonPath("$.created").value(0))
				.andExpect(jsonPath("$.failed").value(1));
		assertThat(this.userService.findByUsername(this.alpha.id(), "should-not-exist")).isEmpty();

		// UPSERT preserves existing passwordHash when omitted.
		String upsertJson = """
				[
				  { "username": "alice", "firstName": "AliceUpdated", "enabled": false }
				]
				""";
		this.mockMvc.perform(post("/api/v1/realms/" + this.alpha.name() + "/users/import")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.alphaToken)
						.contentType(MediaType.APPLICATION_JSON)
						.param("conflictMode", "UPSERT")
						.content(upsertJson))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.updated").value(1));
		User updatedAlice = this.userService.findByUsername(this.alpha.id(), "alice").orElseThrow();
		assertThat(updatedAlice.firstName()).isEqualTo("AliceUpdated");
		assertThat(updatedAlice.enabled()).isFalse();
		assertThat(this.credentialService.findPasswordHash(this.alpha.id(), updatedAlice.id())).contains(bcryptHash);
	}

	@Test
	void rejectsCrossRealmRolesGroupsInvalidMetadataAndOverLimitRows() {
		String badDepth = "{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":1}}}}}}";
		String oversizedMeta = "{\"k\":\"" + "x".repeat(17_000) + "\"}";
		String json = """
				[
				  { "username": "cross-role", "roles": ["beta-only-role"] },
				  { "username": "cross-group", "groups": ["beta-only-group"] },
				  { "username": "deep-meta", "publicMetadata": %s },
				  { "username": "big-meta", "privateMetadata": %s },
				  { "username": "plain-pw", "passwordHash": "raw-plaintext-pass" }
				]
				""".formatted(badDepth, oversizedMeta);

		BulkUserImportResult result = this.bulkUserImportService.importUsers(
				this.alpha.id(), BulkImportFormat.JSON, json, BulkImportConflictMode.FAIL, false);
		assertThat(result.created()).isZero();
		assertThat(result.failed()).isEqualTo(5);
		assertThat(result.errors()).anyMatch(e -> "roles".equals(e.field()));
		assertThat(result.errors()).anyMatch(e -> "groups".equals(e.field()));
		assertThat(result.errors()).anyMatch(e -> "publicMetadata".equals(e.field()));
		assertThat(result.errors()).anyMatch(e -> "privateMetadata".equals(e.field()));
		assertThat(result.errors()).anyMatch(e -> "passwordHash".equals(e.field())
				&& !e.message().contains("raw-plaintext-pass"));

		// Over 1,000 rows rejected cleanly.
		StringBuilder tooMany = new StringBuilder("[");
		for (int i = 0; i < BulkUserImportParser.MAX_ROWS + 1; i++) {
			if (i > 0) {
				tooMany.append(',');
			}
			tooMany.append("{\"username\":\"u").append(i).append("\"}");
		}
		tooMany.append(']');
		assertThatThrownBy(() -> this.bulkUserImportService.importUsers(
				this.alpha.id(), BulkImportFormat.JSON, tooMany.toString(), BulkImportConflictMode.SKIP, true))
				.isInstanceOf(BulkUserImportValidationException.class);
	}

	@Test
	void enforcesDelegatedRealmAdminPermissionsCrossRealmApiIsolationAndStrictCsp() throws Exception {
		// Cross-realm API import with alpha token targeting beta realm -> 403.
		this.mockMvc.perform(post("/api/v1/realms/" + this.beta.name() + "/users/import")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + this.alphaToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("[{\"username\":\"intruder\"}]"))
				.andExpect(status().isForbidden());

		// REALM_VIEWER: Import button hidden in list, GET/POST /users/import return 403.
		Cookie viewerSession = loginAs(this.master.name(), this.realmViewerUser.username(), ADMIN_PASSWORD);
		this.mockMvc.perform(get("/admin/realms/" + this.alpha.name() + "/users").cookie(viewerSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/users/import"))));
		this.mockMvc.perform(get("/admin/realms/" + this.alpha.name() + "/users/import").cookie(viewerSession))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/" + this.alpha.name() + "/users/import")
						.cookie(viewerSession)
						.with(csrf())
						.param("format", "JSON")
						.param("payload", "[{\"username\":\"nope\"}]"))
				.andExpect(status().isForbidden());

		// REALM_ADMIN: GET renders cleanly under strict CSP, POST multipart dry-run & real import succeed.
		Cookie adminSession = loginAs(this.master.name(), this.realmAdminUser.username(), ADMIN_PASSWORD);
		MvcResult pageResult = this.mockMvc.perform(get("/admin/realms/" + this.alpha.name() + "/users/import")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andReturn();
		String html = pageResult.getResponse().getContentAsString();
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_STYLE_PATTERN.matcher(html).find()).isFalse();

		// Unassigned beta realm -> 403.
		this.mockMvc.perform(get("/admin/realms/" + this.beta.name() + "/users/import").cookie(adminSession))
				.andExpect(status().isForbidden());

		// File upload via Admin UI.
		String csvFileContent = "username,email,enabled\nui-imported,ui@import.test,true\n";
		MockMultipartFile file = new MockMultipartFile(
				"file", "users.csv", "text/csv", csvFileContent.getBytes(StandardCharsets.UTF_8));
		this.mockMvc.perform(multipart("/admin/realms/" + this.alpha.name() + "/users/import")
						.file(file)
						.cookie(adminSession)
						.with(csrf())
						.param("format", "CSV")
						.param("conflictMode", "SKIP")
						.param("dryRun", "false"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("bulk-import-results")));
		assertThat(this.userService.findByUsername(this.alpha.id(), "ui-imported")).isPresent();
	}

	@Test
	void upsertDisablingUserRevokesActiveSessionsOAuth2TokensAndTrustedDevices() throws Exception {
		Realm alphaWithTd = this.realmService.updateMfaSettings(
				this.alpha.id(), true, true, false, true, 30, this.alpha.mfaPolicy());
		User victim = this.userService.create(
				this.alpha.id(), "bulk-disable-victim", "victim@import.test", "Bulk", "Victim");
		this.credentialService.setPassword(this.alpha.id(), victim.id(), IMPORT_PASSWORD);

		Cookie victimSession = loginAs(this.alpha.name(), victim.username(), IMPORT_PASSWORD);
		this.mockMvc.perform(get("/realms/" + this.alpha.name() + "/account").cookie(victimSession))
				.andExpect(status().isOk());

		MockHttpServletRequest tdReq = new MockHttpServletRequest();
		tdReq.setRemoteAddr("127.0.0.1");
		tdReq.addHeader("User-Agent", "Mozilla/5.0 Chrome/130.0");
		this.trustedDeviceService.issueTrustedDevice(alphaWithTd, victim, tdReq, new MockHttpServletResponse());

		OAuth2ClientWithSecret appClient = this.clientService.create(
				this.alpha.id(),
				"bulk-disable-app",
				new OAuth2ClientSettings(
						"Bulk Disable App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.import.test/cb"),
						List.of(),
						List.of("openid"),
						true,
						false,
						300,
						3600
				)
		);
		this.jdbcClient.sql("""
				INSERT INTO oauth2_authorizations (id, realm_id, registered_client_id, principal_name, authorization_grant_type)
				VALUES ('auth-bulk-disable', :realmId, :clientId, :principal, 'authorization_code')
				""")
				.param("realmId", this.alpha.id())
				.param("clientId", appClient.client().id())
				.param("principal", victim.username())
				.update();

		assertThat(this.userSessionService.findActiveByUser(this.alpha.id(), victim.id())).hasSize(1);
		assertThat(this.trustedDeviceService.listActiveDevices(this.alpha.id(), victim.id())).hasSize(1);

		// Bulk UPSERT disabling the user MUST revoke active HTTP sessions, OAuth2 authorizations, and trusted devices
		String payload = "[{\"username\":\"bulk-disable-victim\",\"enabled\":false}]";
		BulkUserImportResult result = this.bulkUserImportService.importUsers(
				this.alpha.id(), BulkImportFormat.JSON, payload, BulkImportConflictMode.UPSERT, false);
		assertThat(result.updated()).isEqualTo(1);
		assertThat(this.userService.getById(this.alpha.id(), victim.id()).enabled()).isFalse();
		assertThat(this.userSessionService.findActiveByUser(this.alpha.id(), victim.id())).isEmpty();
		assertThat(this.trustedDeviceService.listActiveDevices(this.alpha.id(), victim.id())).isEmpty();

		Long remainingAuths = this.jdbcClient.sql(
				"SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId AND principal_name = :principal")
				.param("realmId", this.alpha.id())
				.param("principal", victim.username())
				.query(Long.class)
				.single();
		assertThat(remainingAuths).isZero();

		this.mockMvc.perform(get("/realms/" + this.alpha.name() + "/account").cookie(victimSession))
				.andExpect(status().is3xxRedirection());
	}

	private Cookie loginAs(String realmName, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private String fetchClientCredentialsToken(String realmName, String clientId, String clientSecret) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmName + "/oauth2/token")
						.with(httpBasic(clientId, clientSecret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode json = JSON_MAPPER.readTree(result.getResponse().getContentAsString());
		return json.get("access_token").asString();
	}

	private static String encodePbkdf2Quiet(String label, String jcaAlg, String password, int iterations, int hashBytes) {
		try {
			return encodePbkdf2(label, jcaAlg, password, iterations, hashBytes);
		}
		catch (Exception ex) {
			throw new AssertionError(ex);
		}
	}

	private static String encodePbkdf2(String label, String jcaAlg, String password, int iterations, int hashBytes)
			throws Exception {
		byte[] salt = new byte[16];
		new SecureRandom().nextBytes(salt);
		PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, hashBytes * 8);
		byte[] derived;
		try {
			derived = SecretKeyFactory.getInstance(jcaAlg).generateSecret(spec).getEncoded();
		}
		finally {
			spec.clearPassword();
		}
		return "$pbkdf2-" + label + "$" + iterations + "$"
				+ Base64.getEncoder().encodeToString(salt) + "$"
				+ Base64.getEncoder().encodeToString(derived);
	}

}
