package com.yigitucun.warden;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import javax.sql.DataSource;

import com.yigitucun.warden.api.web.RoleApiController;
import com.yigitucun.warden.api.web.dto.PermissionApiDtos.PermissionResponse;
import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.attackprotection.infrastructure.AltchaReplayRepository;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.mfa.domain.EmailMfaChallenge;
import com.yigitucun.warden.mfa.infrastructure.EmailMfaChallengeRepository;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDelivery;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDeliveryStatus;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutDeliveryRepository;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.retention.application.DataRetentionResult;
import com.yigitucun.warden.retention.application.DataRetentionService;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupMemberView;
import com.yigitucun.warden.scim.infrastructure.ScimGroupQueryRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.user.infrastructure.UserQueryRepository;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"warden.webhooks.allow-insecure-targets=true",
		"warden.oidc.backchannel-logout.allow-insecure-targets=true"
})
class HardeningPackage3HaAndDataIntegrationTest extends AbstractIntegrationTest {

	private static final HexFormat HEX = HexFormat.of();
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private DataSource dataSource;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private UserQueryRepository userQueryRepository;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private PermissionService permissionService;

	@Autowired
	private RoleApiController roleApiController;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private KeyEncryptionService keyEncryptionService;

	@Autowired
	private WebhookService webhookService;

	@Autowired
	private WebhookDeliveryRepository webhookDeliveryRepository;

	@Autowired
	private BackChannelLogoutDeliveryRepository backChannelLogoutDeliveryRepository;

	@Autowired
	private EmailMfaChallengeRepository emailMfaChallengeRepository;

	@Autowired
	private AltchaReplayRepository altchaReplayRepository;

	@Autowired
	private DataRetentionService dataRetentionService;

	@Autowired
	private SecurityEventRecorder securityEventRecorder;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private ScimGroupQueryRepository scimGroupQueryRepository;

	private final List<UUID> createdRealmIds = new ArrayList<>();

	private Realm createTestRealm(String prefix) {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = this.realmService.create(prefix + "-" + suffix, "Test " + prefix);
		this.createdRealmIds.add(realm.id());
		return realm;
	}

	@AfterEach
	void tearDown() {
		for (UUID realmId : this.createdRealmIds) {
			cleanupRealm(realmId);
		}
		this.createdRealmIds.clear();
		this.jdbcClient.sql("DELETE FROM SPRING_SESSION").update();
	}

	private void cleanupRealm(UUID realmId) {
		if (this.realmService.findById(realmId).isEmpty()) {
			return;
		}
		this.jdbcClient.sql("DELETE FROM altcha_consumed_challenges WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM email_mfa_challenges WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM security_alerts WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM oidc_backchannel_logout_deliveries WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM webhook_deliveries WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM realm_webhooks WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM oauth2_refresh_token_history WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM role_permissions WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM permissions WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", realmId).update();
		this.clientService.findAllByRealm(realmId).forEach(c -> this.clientService.delete(realmId, c.id()));
		this.userService.findAllByRealm(realmId).forEach(u -> {
			this.credentialService.deleteAllForUser(realmId, u.id());
			this.userService.delete(realmId, u.id());
		});
		this.realmService.findById(realmId).ifPresent(r -> this.realmService.delete(r.id()));
	}

	@Test
	void p0_4_scimUserWith180CharUsernameLogsInAndPersistsSpringSession() throws Exception {
		Realm realm = createTestRealm("p04-scim");
		String localPart = "scim.enterprise.long.identity." + "x".repeat(130);
		String longUsername = localPart + "@corp.example.test";
		assertThat(longUsername.length()).isBetween(170, 200);

		User user = this.userService.createScimUser(
				realm.id(), longUsername, longUsername, "Long", "ScimUser", "ext-180", true);
		this.credentialService.setPassword(realm.id(), user.id(), "LongScimPassword123!");

		MvcResult loginResult = this.mockMvc.perform(post("/realms/{realm}/login", realm.name())
						.with(csrf())
						.param("username", longUsername)
						.param("password", "LongScimPassword123!"))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();

		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();

		List<String> principalNames = this.jdbcClient.sql("""
				SELECT PRINCIPAL_NAME
				FROM SPRING_SESSION
				WHERE PRINCIPAL_NAME IS NOT NULL
				""")
				.query(String.class)
				.list();
		assertThat(principalNames).anySatisfy(principal -> {
			assertThat(principal).contains(longUsername);
			assertThat(principal.length()).isGreaterThan(100);
		});
	}

	@Test
	void p0_6_concurrentRoleGetOrCreateAndBootstrapAdminRunnerAreRaceSafe() throws Exception {
		Realm realm = createTestRealm("p06-ha");

		List<Role> roles = runConcurrently(6, () -> this.roleService.getOrCreate(
				realm.id(), "concurrent-role", "Created concurrently"));
		assertThat(roles).hasSize(6);
		UUID winningId = roles.getFirst().id();
		assertThat(roles).allSatisfy(role -> assertThat(role.id()).isEqualTo(winningId));

		// BootstrapAdminRunner with real DataSource advisory lock executes safely concurrently.
		String uniqueAdmin = "boot-" + UUID.randomUUID().toString().substring(0, 8);
		Realm master = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(master.id(), Role.ADMIN_ROLE_NAME, "System administrator role");
		boolean masterAlreadyHadAdmin = this.roleService.hasAnyUserWithRole(master.id(), adminRole.id());

		try {
			List<Boolean> completed = runConcurrently(3, () -> {
				BootstrapAdminRunner runner = new BootstrapAdminRunner(
						this.realmService,
						this.userService,
						this.credentialService,
						this.roleService,
						this.dataSource,
						uniqueAdmin,
						"StrongBootstrapPass123!"
				);
				runner.run(new DefaultApplicationArguments());
				return Boolean.TRUE;
			});
			assertThat(completed).containsOnly(Boolean.TRUE);
			if (!masterAlreadyHadAdmin) {
				assertThat(this.userService.findByUsername(master.id(), uniqueAdmin)).isPresent();
			}
		}
		finally {
			this.userService.findByUsername(master.id(), uniqueAdmin).ifPresent(created -> {
				this.jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :r AND user_id = :u")
						.param("r", master.id())
						.param("u", created.id())
						.update();
				this.credentialService.deleteAllForUser(master.id(), created.id());
				this.userService.delete(master.id(), created.id());
			});
		}
	}

	@Test
	void p0_7_concurrentJwkGetOrCreateAndRotateMaintainExactlyOneActiveKey() throws Exception {
		Realm realm = createTestRealm("p07-jwk");

		// 1. Concurrent lazy initialization on empty realm: all 6 threads converge on the same single active key
		List<JwkKey> initialKeys = runConcurrently(6, () -> this.jwkKeyService.getOrCreateActiveKey(realm.id()));
		assertThat(initialKeys).hasSize(6);
		UUID winningId = initialKeys.getFirst().id();
		assertThat(initialKeys).allSatisfy(k -> assertThat(k.id()).isEqualTo(winningId));

		long activeAfterInit = countActiveKeys(realm.id());
		assertThat(activeAfterInit).isEqualTo(1L);

		// 2. Concurrent rotations: serialized by realm advisory lock; always leaves exactly 1 active key
		List<JwkKey> rotatedKeys = runConcurrently(6, () -> this.jwkKeyService.rotateKey(realm.id(), JwkKey.ALGORITHM_RS256));
		assertThat(rotatedKeys).hasSize(6);
		assertThat(rotatedKeys.stream().map(JwkKey::id).distinct().count()).isEqualTo(6L);
		assertThat(countActiveKeys(realm.id())).isEqualTo(1L);
		assertThat(this.jwkKeyService.findAllByRealm(realm.id())).hasSize(7);
	}

	@Test
	void p0_8_outboxLeaseFencingPreventsStaleWorkerFromOverwritingNewerOrCompletedDeliveries() {
		Realm realm = createTestRealm("p08-outbox");
		Instant now = Instant.now();

		// --- 1. WebhookDeliveryRepository fencing ---
		var webhook = this.webhookService.create(
				realm.id(), "Fenced Webhook", "http://127.0.0.1:19999/hook", true, List.of("USER_CREATED")).webhook();
		UUID deliveryId = UUID.randomUUID();
		this.webhookDeliveryRepository.insert(new WebhookDelivery(
				deliveryId, webhook.id(), realm.id(), UUID.randomUUID(), "USER_CREATED", "{\"ok\":true}",
				WebhookDeliveryStatus.PENDING, 0, now.minusSeconds(10), null, null, null, now.minusSeconds(10)
		));

		// Worker A claims attempt 1 with a short lease
		List<WebhookDelivery> claimA = this.webhookDeliveryRepository.claimDueDeliveries(
				now, now.plusSeconds(1), 5, 10);
		assertThat(claimA).hasSize(1);
		assertThat(claimA.getFirst().attemptCount()).isEqualTo(1);
		assertThat(claimA.getFirst().status()).isEqualTo(WebhookDeliveryStatus.PENDING);

		// Lease expires; Worker B claims attempt 2 and finishes SUCCEEDED
		List<WebhookDelivery> claimB = this.webhookDeliveryRepository.claimDueDeliveries(
				now.plusSeconds(5), now.plusSeconds(60), 5, 10);
		assertThat(claimB).hasSize(1);
		assertThat(claimB.getFirst().attemptCount()).isEqualTo(2);

		// Stale Worker A (expectedAttemptCount=1) cannot overwrite Worker B's active lease
		assertThat(this.webhookDeliveryRepository.markFailedOrDead(
				realm.id(), deliveryId, WebhookDeliveryStatus.FAILED, 1,
				now.plusSeconds(10), 500, "Stale worker A failure"
		)).isFalse();

		// Worker B succeeds (expectedAttemptCount=2)
		assertThat(this.webhookDeliveryRepository.markSucceeded(
				realm.id(), deliveryId, 2, 200, now.plusSeconds(6)
		)).isTrue();

		// Stale Worker A cannot overwrite SUCCEEDED back to FAILED or DEAD or re-mark SUCCEEDED
		assertThat(this.webhookDeliveryRepository.markFailedOrDead(
				realm.id(), deliveryId, WebhookDeliveryStatus.DEAD, 1,
				now.plusSeconds(10), 503, "Stale worker A late error"
		)).isFalse();
		assertThat(this.webhookDeliveryRepository.markSucceeded(
				realm.id(), deliveryId, 2, 200, now.plusSeconds(7)
		)).isFalse();

		WebhookDelivery finalWebhookRow = this.webhookDeliveryRepository.findByRealmIdAndId(realm.id(), deliveryId).orElseThrow();
		assertThat(finalWebhookRow.status()).isEqualTo(WebhookDeliveryStatus.SUCCEEDED);
		assertThat(finalWebhookRow.attemptCount()).isEqualTo(2);
		assertThat(finalWebhookRow.lastHttpStatus()).isEqualTo(200);
		assertThat(finalWebhookRow.lastError()).isNull();

		// --- 2. BackChannelLogoutDeliveryRepository fencing ---
		OAuth2Client client = this.clientService.create(
				realm.id(),
				"bcl-fence-client",
				new OAuth2ClientSettings(
						"BCL Fence Client",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://rp.example.test/cb"),
						List.of(),
						List.of("openid"),
						true,
						false,
						300,
						3600
				)
		).client();

		UUID bclId = UUID.randomUUID();
		this.backChannelLogoutDeliveryRepository.insert(new BackChannelLogoutDelivery(
				bclId, realm.id(), client.id(), client.clientId(), null, "sid-fence-1",
				"https://auth.example.test/realms/" + realm.name(),
				"http://127.0.0.1:19999/bcl",
				"jti-init", "sub-1",
				BackChannelLogoutDeliveryStatus.PENDING, 0, 5, now.minusSeconds(10),
				null, null, now.minusSeconds(10), null
		));

		List<BackChannelLogoutDelivery> bclClaimA = this.backChannelLogoutDeliveryRepository.claimDueDeliveries(
				now, now.plusSeconds(1), 10);
		assertThat(bclClaimA).hasSize(1);
		assertThat(bclClaimA.getFirst().attemptCount()).isEqualTo(1);

		List<BackChannelLogoutDelivery> bclClaimB = this.backChannelLogoutDeliveryRepository.claimDueDeliveries(
				now.plusSeconds(5), now.plusSeconds(60), 10);
		assertThat(bclClaimB).hasSize(1);
		assertThat(bclClaimB.getFirst().attemptCount()).isEqualTo(2);

		// Stale Worker A (expectedAttemptCount=1) rejected for retry & failure
		assertThat(this.backChannelLogoutDeliveryRepository.markRetryScheduled(
				realm.id(), bclId, 1, "jti-stale", now.plusSeconds(30), 502, "Stale retry"
		)).isFalse();
		assertThat(this.backChannelLogoutDeliveryRepository.markFailed(
				realm.id(), bclId, 1, "jti-stale", 500, "Stale fail"
		)).isFalse();

		// Worker B succeeds (expectedAttemptCount=2)
		assertThat(this.backChannelLogoutDeliveryRepository.markDelivered(
				realm.id(), bclId, 2, "jti-winner", 200, now.plusSeconds(6)
		)).isTrue();

		// Stale Worker A & duplicate Worker B cannot overwrite DELIVERED
		assertThat(this.backChannelLogoutDeliveryRepository.markFailed(
				realm.id(), bclId, 1, "jti-stale", 503, "Late error"
		)).isFalse();
		assertThat(this.backChannelLogoutDeliveryRepository.markRetryScheduled(
				realm.id(), bclId, 2, "jti-dup", now.plusSeconds(60), 500, "Duplicate retry"
		)).isFalse();

		BackChannelLogoutDelivery finalBclRow = this.backChannelLogoutDeliveryRepository
				.findByRealmIdAndId(realm.id(), bclId).orElseThrow();
		assertThat(finalBclRow.status()).isEqualTo(BackChannelLogoutDeliveryStatus.DELIVERED);
		assertThat(finalBclRow.attemptCount()).isEqualTo(2);
		assertThat(finalBclRow.logoutTokenJti()).isEqualTo("jti-winner");
		assertThat(finalBclRow.lastError()).isNull();
	}

	@Test
	void p1_13_emptyRealmWithJwksAndRefreshTokenHistoryDeletesCleanlyAndV57SchemaMatches() {
		Realm realm = createTestRealm("p113-del");

		// Generate active JWK key + issue a client & refresh token history row, then remove client (empty realm)
		this.jwkKeyService.getOrCreateActiveKey(realm.id());
		OAuth2Client client = this.clientService.create(
				realm.id(),
				"temp-client",
				new OAuth2ClientSettings(
						"Temp Client",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of("https://app.example.test/cb"),
						List.of(),
						List.of("openid"),
						true,
						false,
						300,
						3600
				)
		).client();

		this.jdbcClient.sql("""
				INSERT INTO oauth2_refresh_token_history (
				    token_hash, realm_id, authorization_id, registered_client_id,
				    principal_name, status, expires_at, created_at
				)
				VALUES (
				    :hash, :realmId, 'auth-1', :clientId,
				    'alice', 'CONSUMED', :expiresAt, :createdAt
				)
				""")
				.param("hash", "a".repeat(64))
				.param("realmId", realm.id())
				.param("clientId", client.id())
				.param("expiresAt", Timestamp.from(Instant.now().plusSeconds(3600)))
				.param("createdAt", Timestamp.from(Instant.now()))
				.update();

		// Remove client so realm is empty of users/clients/roles, leaving jwk_keys behind
		this.clientService.delete(realm.id(), client.id());

		// Also insert an audit/ALTCHA row referencing the realm to verify full cascade
		this.altchaReplayRepository.markConsumedIfUnused(
				realm.id(), "b".repeat(64), Instant.now().plusSeconds(300), Instant.now());

		// Verify FK cascade definitions in PostgreSQL catalog
		assertThat(fkDeleteAction("fk_jwk_keys_realm")).isEqualTo("c");
		assertThat(fkDeleteAction("fk_ort_history_realm")).isEqualTo("c");

		// Realm deletes cleanly with zero FK violations
		this.realmService.delete(realm.id());
		assertThat(this.realmService.findById(realm.id())).isEmpty();
		assertThat(this.jdbcClient.sql("SELECT COUNT(*) FROM jwk_keys WHERE realm_id = :id")
				.param("id", realm.id()).query(Long.class).single()).isZero();
		assertThat(this.jdbcClient.sql("SELECT COUNT(*) FROM altcha_consumed_challenges WHERE realm_id = :id")
				.param("id", realm.id()).query(Long.class).single()).isZero();

		// Verify V57 indexes exist and dropped redundant prefix indexes do not exist
		Set<String> indexes = Set.copyOf(this.jdbcClient.sql("""
				SELECT indexname
				FROM pg_indexes
				WHERE schemaname = 'public'
				""")
				.query(String.class)
				.list());
		assertThat(indexes).contains(
				"uq_jwk_keys_realm_single_active",
				"idx_altcha_consumed_challenges_expires_at",
				"uq_security_alerts_open_dedup",
				"idx_ort_history_realm_principal_unrevoked",
				"idx_users_realm_lower_scim_external_id",
				"idx_groups_realm_lower_scim_external_id",
				"idx_groups_realm_lower_name",
				"idx_email_mfa_challenges_expires_at",
				"idx_oidc_bcl_deliveries_realm_user",
				"idx_ort_history_realm_client",
				"idx_user_invitations_realm_inviter",
				"idx_user_invitations_realm_client",
				"idx_user_invitation_roles_realm_role",
				"idx_user_invitation_org_roles_realm_org_role",
				"idx_waitlist_realm_reviewed_by",
				"idx_delegated_realm_admins_granted_by"
		);
		assertThat(indexes).doesNotContain(
				"idx_user_sessions_session_id",
				"idx_oauth2_resource_servers_realm_id",
				"idx_organizations_realm_id",
				"idx_permissions_realm_id",
				"idx_role_permissions_realm_role",
				"idx_scim_tokens_realm_id"
		);
	}

	@Test
	void p1_13_and_p1_14_dataRetentionCleansExpiredEmailMfaAndAltchaChallengesAndRespectsShutdownSignal() {
		Realm realm = createTestRealm("p113-ret");
		User user = this.userService.create(realm.id(), "mfa-user", "mfa@example.test", "Mfa", "User");
		Instant now = Instant.now();

		// 1. Expired vs active email_mfa_challenges
		EmailMfaChallenge expiredMfa = this.emailMfaChallengeRepository.insert(new EmailMfaChallenge(
				UUID.randomUUID(), realm.id(), user.id(), "hash-exp", "salt-exp",
				0, 5, now.minus(Duration.ofDays(2)), null, now.minus(Duration.ofDays(2)), now.minus(Duration.ofDays(2))
		));
		EmailMfaChallenge activeMfa = this.emailMfaChallengeRepository.insert(new EmailMfaChallenge(
				UUID.randomUUID(), realm.id(), user.id(), "hash-act", "salt-act",
				0, 5, now.plusSeconds(300), null, now, now
		));

		// 2. Expired vs active altcha_consumed_challenges
		String expiredAltchaHash = "1".repeat(64);
		String activeAltchaHash = "2".repeat(64);
		this.altchaReplayRepository.markConsumedIfUnused(
				realm.id(), expiredAltchaHash, now.minusSeconds(60), now.minusSeconds(360));
		this.altchaReplayRepository.markConsumedIfUnused(
				realm.id(), activeAltchaHash, now.plusSeconds(300), now);

		// Graceful shutdown probe: returning false immediately deletes 0 rows
		DataRetentionResult aborted = this.dataRetentionService.runCleanup(() -> false);
		assertThat(aborted.lockAcquired()).isTrue();
		assertThat(aborted.totalDeleted()).isZero();

		// Normal cleanup purges expired rows and preserves active ones
		DataRetentionResult result = this.dataRetentionService.runCleanup();
		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.emailMfaChallengesDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.altchaConsumedChallengesDeleted()).isGreaterThanOrEqualTo(1);

		assertThat(this.jdbcClient.sql("SELECT COUNT(*) FROM email_mfa_challenges WHERE id = :id")
				.param("id", expiredMfa.id()).query(Long.class).single()).isZero();
		assertThat(this.jdbcClient.sql("SELECT COUNT(*) FROM email_mfa_challenges WHERE id = :id")
				.param("id", activeMfa.id()).query(Long.class).single()).isEqualTo(1L);

		assertThat(this.jdbcClient.sql("""
				SELECT COUNT(*) FROM altcha_consumed_challenges
				WHERE realm_id = :r AND challenge_hash = :h
				""").param("r", realm.id()).param("h", expiredAltchaHash).query(Long.class).single()).isZero();
		assertThat(this.jdbcClient.sql("""
				SELECT COUNT(*) FROM altcha_consumed_challenges
				WHERE realm_id = :r AND challenge_hash = :h
				""").param("r", realm.id()).param("h", activeAltchaHash).query(Long.class).single()).isEqualTo(1L);
	}

	@Test
	void p1_14_concurrentRecordFailedLoginIncrementsAtomicallyWithoutLostUpdates() throws Exception {
		Realm realm = createTestRealm("p114-bf");
		User user = this.userService.create(realm.id(), "bf-target", "bf@example.test", "Brute", "Target");

		int concurrency = 10;
		List<User> results = runConcurrently(concurrency, () ->
				this.userService.recordFailedLogin(realm.id(), user.id(), 5, 900, 900));
		assertThat(results).hasSize(concurrency);

		User reloaded = this.userService.getById(realm.id(), user.id());
		assertThat(reloaded.failedLoginAttempts()).isEqualTo(concurrency);
		assertThat(reloaded.lockedUntil()).isNotNull();
		assertThat(reloaded.lockedUntil()).isAfter(Instant.now());
	}

	@Test
	void p1_14_altchaRejectsReplayAcrossSeparateServiceInstancesUsingSharedPostgresTable() throws Exception {
		Realm realm = createTestRealm("p114-altcha");
		AltchaService nodeA = new AltchaService(this.keyEncryptionService, this.altchaReplayRepository);
		AltchaService nodeB = new AltchaService(this.keyEncryptionService, this.altchaReplayRepository);

		RealmAttackProtection settings = RealmAttackProtection.defaults(realm.id()).withBotDetection(
				true,
				BotDetectionProvider.ALTCHA,
				null,
				null,
				"",
				TurnstilePolicy.ALWAYS,
				TurnstilePolicy.NEVER,
				TurnstilePolicy.NEVER,
				3,
				false,
				RealmAttackProtection.MIN_ALTCHA_DIFFICULTY,
				300,
				Instant.now()
		);

		AltchaService.AltchaChallenge challenge = nodeA.generateChallenge(realm.id(), TurnstileFlow.LOGIN, settings);
		int solution = solveAltchaChallenge(challenge);
		String payload = encodeAltchaPayload(challenge, solution);

		// First node accepts valid solution
		TurnstileService.TurnstileVerificationResult first =
				nodeA.verify(settings, TurnstileFlow.LOGIN, payload, "203.0.113.10");
		assertThat(first.allowed()).isTrue();

		// Independent second node (different instance, no shared in-memory state) rejects replay via PostgreSQL
		TurnstileService.TurnstileVerificationResult replayOnNodeB =
				nodeB.verify(settings, TurnstileFlow.LOGIN, payload, "203.0.113.11");
		assertThat(replayOnNodeB.allowed()).isFalse();
		assertThat(replayOnNodeB.failureReason()).isEqualTo("replay_detected");
	}

	@Test
	void p2_6_concurrentSecurityAlertsAtomicallyDeduplicateToSingleOpenRow() throws Exception {
		Realm realm = createTestRealm("p26-alert");

		int concurrency = 8;
		List<Boolean> results = runConcurrently(concurrency, () -> {
			this.securityEventRecorder.recordOrBumpAlert(
					realm.id(),
					"BRUTE_FORCE_LOCKOUT",
					SecurityAlertSeverity.HIGH,
					"Brute force detected",
					"Repeated failures",
					"alice",
					"198.51.100.42",
					"web-app",
					"{\"attempt\":true}"
			);
			return Boolean.TRUE;
		});
		assertThat(results).containsOnly(Boolean.TRUE);

		List<Long> counts = this.jdbcClient.sql("""
				SELECT occurrence_count
				FROM security_alerts
				WHERE realm_id = :r
				  AND alert_type = 'BRUTE_FORCE_LOCKOUT'
				  AND status = 'OPEN'
				""")
				.param("r", realm.id())
				.query(Long.class)
				.list();
		assertThat(counts).containsExactly((long) concurrency);
	}

	@Test
	void p1_15_queryBoundsAndBatchQueriesProduceExactResults() {
		Realm realm = createTestRealm("p115-query");

		// 1. UserQueryRepository.findExistingUsernames & findUsernamesByBaseOrDashPrefix (exact IN lookup)
		this.userService.create(realm.id(), "jdoe", "jdoe@example.test", "John", "Doe");
		this.userService.create(realm.id(), "jdoe-1", "jdoe1@example.test", "John", "Doe1");
		this.userService.create(realm.id(), "jdoe-extra", "jdoe-extra@example.test", "John", "Extra");

		List<String> matched = this.userQueryRepository.findUsernamesByBaseOrDashPrefix(realm.id(), "jdoe");
		assertThat(matched).containsExactlyInAnyOrder("jdoe", "jdoe-1");
		assertThat(this.userQueryRepository.findExistingUsernames(realm.id(), List.of("jdoe", "jdoe-extra", "missing")))
				.containsExactlyInAnyOrder("jdoe", "jdoe-extra");

		// 2. RoleApiController.listPermissions batch role-count aggregation
		Role roleA = this.roleService.create(realm.id(), "role-a", "Role A");
		Role roleB = this.roleService.create(realm.id(), "role-b", "Role B");
		Permission permShared = this.permissionService.create(realm.id(), "orders:read", "Read orders");
		Permission permSingle = this.permissionService.create(realm.id(), "orders:write", "Write orders");
		this.permissionService.assignPermissionToRole(realm.id(), roleA.id(), permShared.id());
		this.permissionService.assignPermissionToRole(realm.id(), roleB.id(), permShared.id());
		this.permissionService.assignPermissionToRole(realm.id(), roleA.id(), permSingle.id());

		List<PermissionResponse> roleAPerms = this.roleApiController.listPermissions(realm.name(), roleA.name());
		assertThat(roleAPerms).hasSize(2);
		assertThat(roleAPerms).anySatisfy(p -> {
			assertThat(p.name()).isEqualTo("orders:read");
			assertThat(p.roleCount()).isEqualTo(2L);
		});
		assertThat(roleAPerms).anySatisfy(p -> {
			assertThat(p.name()).isEqualTo("orders:write");
			assertThat(p.roleCount()).isEqualTo(1L);
		});

		// 3. RealmExportService.exportOrganizations batch export across multiple orgs
		Organization org1 = this.organizationService.create(realm.id(), "org-one", "Org One");
		Organization org2 = this.organizationService.create(realm.id(), "org-two", "Org Two");
		this.organizationService.createRole(realm.id(), org1.id(), "owner", "Org owner");
		this.organizationService.createRole(realm.id(), org2.id(), "viewer", "Org viewer");
		RealmConfigDocument exported = this.realmExportService.exportDocument(realm.id());
		assertThat(exported.realm().organizations()).hasSize(2);
		assertThat(exported.realm().organizations())
				.anySatisfy(o -> {
					assertThat(o.name()).isEqualTo("org-one");
					assertThat(o.roles()).extracting(RealmConfigDocument.OrganizationRoleConfig::name)
							.containsExactly("owner");
				})
				.anySatisfy(o -> {
					assertThat(o.name()).isEqualTo("org-two");
					assertThat(o.roles()).extracting(RealmConfigDocument.OrganizationRoleConfig::name)
							.containsExactly("viewer");
				});

		// 4. ScimGroupQueryRepository.findMembersForGroups respects per-group and total safety bounds
		Group g1 = this.groupService.create(realm.id(), "bounded-g1", "Bounded 1");
		Group g2 = this.groupService.create(realm.id(), "bounded-g2", "Bounded 2");
		for (int i = 0; i < 4; i++) {
			User member = this.userService.create(
					realm.id(), "member-" + i, "member-" + i + "@example.test", "Member", String.valueOf(i));
			this.groupService.addMember(realm.id(), g1.id(), member.id());
			this.groupService.addMember(realm.id(), g2.id(), member.id());
		}
		Map<UUID, List<ScimGroupMemberView>> perGroupBounded = this.scimGroupQueryRepository.findMembersForGroups(
				realm.id(), null, List.of(g1.id(), g2.id()), 2, 100);
		assertThat(perGroupBounded.get(g1.id())).hasSize(2);
		assertThat(perGroupBounded.get(g2.id())).hasSize(2);

		Map<UUID, List<ScimGroupMemberView>> totalBounded = this.scimGroupQueryRepository.findMembersForGroups(
				realm.id(), null, List.of(g1.id(), g2.id()), 10, 3);
		int totalMembers = totalBounded.values().stream().mapToInt(List::size).sum();
		assertThat(totalMembers).isEqualTo(3);
	}

	private long countActiveKeys(UUID realmId) {
		return this.jdbcClient.sql("SELECT COUNT(*) FROM jwk_keys WHERE realm_id = :r AND active = TRUE")
				.param("r", realmId)
				.query(Long.class)
				.single();
	}

	private String fkDeleteAction(String constraintName) {
		return this.jdbcClient.sql("""
				SELECT confdeltype::text
				FROM pg_constraint
				WHERE conname = :name
				""")
				.param("name", constraintName)
				.query(String.class)
				.single();
	}

	private static <T> List<T> runConcurrently(int threads, Callable<T> action) throws Exception {
		ExecutorService pool = Executors.newFixedThreadPool(threads);
		CountDownLatch ready = new CountDownLatch(threads);
		CountDownLatch go = new CountDownLatch(1);
		List<Future<T>> futures = new ArrayList<>(threads);
		try {
			for (int i = 0; i < threads; i++) {
				futures.add(pool.submit(() -> {
					ready.countDown();
					if (!go.await(10, TimeUnit.SECONDS)) {
						throw new IllegalStateException("Timed out waiting to start concurrent test");
					}
					return action.call();
				}));
			}
			assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
			go.countDown();
			List<T> results = new ArrayList<>(threads);
			for (Future<T> future : futures) {
				results.add(future.get(30, TimeUnit.SECONDS));
			}
			return results;
		}
		finally {
			pool.shutdownNow();
			pool.awaitTermination(5, TimeUnit.SECONDS);
		}
	}

	private static int solveAltchaChallenge(AltchaService.AltchaChallenge challenge) throws Exception {
		MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
		for (int i = 0; i <= challenge.maxnumber(); i++) {
			sha256.reset();
			String digest = HEX.formatHex(sha256.digest((challenge.salt() + i).getBytes(StandardCharsets.UTF_8)));
			if (digest.equals(challenge.challenge())) {
				return i;
			}
		}
		throw new AssertionError("Failed to solve ALTCHA challenge within maxnumber");
	}

	private static String encodeAltchaPayload(AltchaService.AltchaChallenge challenge, int number) {
		ObjectNode node = JSON_MAPPER.createObjectNode();
		node.put("algorithm", challenge.algorithm());
		node.put("challenge", challenge.challenge());
		node.put("number", number);
		node.put("salt", challenge.salt());
		node.put("signature", challenge.signature());
		return Base64.getEncoder().encodeToString(
				JSON_MAPPER.writeValueAsString(node).getBytes(StandardCharsets.UTF_8));
	}

}
