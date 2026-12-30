package com.yigitucun.warden.webhook;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.sun.net.httpserver.HttpServer;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.webhook.application.WebhookDeliveryService;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.application.WebhookSigner;
import com.yigitucun.warden.webhook.application.WebhookWithSecret;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryWorker;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"warden.webhooks.enabled=true",
		"warden.webhooks.allow-insecure-targets=true",
		"warden.webhooks.max-attempts=3",
		"warden.webhooks.poll-interval-ms=200"
})
class WebhookIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";
	private static final Pattern ONE_TIME_SECRET_PATTERN = Pattern.compile(
			"<code class=\"font-mono text-xs text-foreground break-all select-all\">(whsec_[0-9a-f]{64})</code>");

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
	private AuditLogService auditLogService;

	@Autowired
	private WebhookService webhookService;

	@Autowired
	private WebhookDeliveryService deliveryService;

	@Autowired
	private WebhookDeliveryRepository deliveryRepository;

	@Autowired
	private WebhookDeliveryWorker deliveryWorker;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private PlatformTransactionManager transactionManager;

	@Autowired
	private JsonMapper jsonMapper;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private HttpServer httpServer;
	private int serverPort;
	private final List<CapturedRequest> capturedRequests = new CopyOnWriteArrayList<>();
	private final AtomicInteger responseStatus = new AtomicInteger(200);
	private final AtomicInteger redirectTargetHits = new AtomicInteger(0);

	@BeforeEach
	void setUp() throws IOException {
		capturedRequests.clear();
		responseStatus.set(200);
		redirectTargetHits.set(0);

		httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		serverPort = httpServer.getAddress().getPort();

		httpServer.createContext("/hook", exchange -> {
			String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			capturedRequests.add(new CapturedRequest(
					exchange.getRequestHeaders().getFirst(WebhookSigner.HEADER_EVENT),
					exchange.getRequestHeaders().getFirst(WebhookSigner.HEADER_DELIVERY),
					exchange.getRequestHeaders().getFirst(WebhookSigner.HEADER_SIGNATURE),
					body
			));
			int status = responseStatus.get();
			byte[] resp = ("status-" + status).getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(status, resp.length);
			exchange.getResponseBody().write(resp);
			exchange.close();
		});

		httpServer.createContext("/redirect", exchange -> {
			exchange.getRequestBody().readAllBytes();
			exchange.getResponseHeaders().add("Location", "http://127.0.0.1:" + serverPort + "/internal-target");
			exchange.sendResponseHeaders(302, -1);
			exchange.close();
		});

		httpServer.createContext("/internal-target", exchange -> {
			redirectTargetHits.incrementAndGet();
			exchange.sendResponseHeaders(200, -1);
			exchange.close();
		});

		httpServer.start();

		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), admin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.findByName("acme")
				.orElseGet(() -> realmService.create("acme", "Acme Corp"));
		globexRealm = realmService.findByName("globex")
				.orElseGet(() -> realmService.create("globex", "Globex Inc"));
	}

	@AfterEach
	void tearDown() {
		if (httpServer != null) {
			httpServer.stop(0);
		}
		jdbcClient.sql("DELETE FROM webhook_deliveries").update();
		jdbcClient.sql("DELETE FROM realm_webhooks").update();
		realmService.findByName("acme").ifPresent(r -> realmService.delete(r.id()));
		realmService.findByName("globex").ifPresent(r -> realmService.delete(r.id()));
	}

	@Test
	void createWebhookShowsOneTimeSecretEncryptsAtRestAndDeliversSignedEvent() throws Exception {
		Cookie adminCookie = loginAsMasterAdmin();

		mockMvc.perform(post("/admin/realms/acme/webhooks")
						.cookie(adminCookie)
						.with(csrf())
						.param("name", "Acme Sink")
						.param("targetUrl", "http://127.0.0.1:" + serverPort + "/hook")
						.param("enabled", "true")
						.param("eventTypes", "USER_CREATED"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/webhooks"));

		MvcResult afterCreate = mockMvc.perform(get("/admin/realms/acme/webhooks")
						.cookie(adminCookie))
				.andExpect(status().isOk())
				.andReturn();

		String firstHtml = afterCreate.getResponse().getContentAsString();
		Matcher matcher = ONE_TIME_SECRET_PATTERN.matcher(firstHtml);
		assertThat(matcher.find()).as("One-time secret banner should be rendered").isTrue();
		String rawSecret = matcher.group(1);

		// Subsequent GET must NOT display the secret again
		String secondHtml = mockMvc.perform(get("/admin/realms/acme/webhooks")
						.cookie(adminCookie))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();
		assertThat(secondHtml).doesNotContain(rawSecret);

		// Secret is stored encrypted in PostgreSQL (AES-GCM v2:<kid>: prefix), never plaintext
		List<RealmWebhook> webhooks = webhookService.findAllByRealm(acmeRealm.id());
		assertThat(webhooks).hasSize(1);
		RealmWebhook created = webhooks.getFirst();
		assertThat(created.secretEncrypted()).startsWith("v2:k1:").doesNotContain(rawSecret);

		// Creating the webhook emitted WEBHOOK_CREATED audit log, which must NOT self-enqueue
		assertThat(webhookService.findRecentDeliveries(acmeRealm.id())).isEmpty();

		// Trigger matching audit event (USER_CREATED)
		auditLogService.record(
				acmeRealm.id(),
				null,
				"admin",
				AuditAction.USER_CREATED,
				"USER",
				UUID.randomUUID().toString(),
				"127.0.0.1",
				"test-agent",
				"password=should-not-leak secret=topsecret"
		);

		awaitCondition(() -> !capturedRequests.isEmpty(), 5_000);

		CapturedRequest received = capturedRequests.getFirst();
		assertThat(received.eventHeader()).isEqualTo("USER_CREATED");
		assertThat(received.deliveryHeader()).isNotBlank();
		assertThat(received.signatureHeader()).startsWith("t=");

		// Verify HMAC-SHA256 signature
		String[] parts = received.signatureHeader().split(",");
		long ts = Long.parseLong(parts[0].substring(2));
		String expectedSig = WebhookSigner.computeSignatureHeader(rawSecret, ts, received.body());
		assertThat(received.signatureHeader()).isEqualTo(expectedSig);

		// Verify payload hygiene: contains safe metadata, NO secrets/passwords/tokens
		JsonNode payload = jsonMapper.readTree(received.body());
		assertThat(payload.get("type").asString()).isEqualTo("USER_CREATED");
		assertThat(payload.get("realm").asString()).isEqualTo("acme");
		assertThat(payload.get("actor").get("username").asString()).isEqualTo("admin");
		assertThat(received.body()).doesNotContain("should-not-leak", "topsecret", rawSecret);

		// Test Ping button delivers webhook.ping cleanly
		capturedRequests.clear();
		mockMvc.perform(post("/admin/realms/acme/webhooks/" + created.id() + "/ping")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/webhooks"));

		assertThat(capturedRequests).hasSize(1);
		CapturedRequest pingReq = capturedRequests.getFirst();
		assertThat(pingReq.eventHeader()).isEqualTo("webhook.ping");
		JsonNode pingPayload = jsonMapper.readTree(pingReq.body());
		assertThat(pingPayload.get("type").asString()).isEqualTo("webhook.ping");
		assertThat(pingPayload.get("attributes").get("ping").asBoolean()).isTrue();
	}

	@Test
	void retriesWithBackoffTransitionsToDeadAndSupportsManualRetry() throws Exception {
		Cookie adminCookie = loginAsMasterAdmin();
		responseStatus.set(500);

		WebhookWithSecret created = webhookService.create(
				acmeRealm.id(),
				"Failing Sink",
				"http://127.0.0.1:" + serverPort + "/hook",
				true,
				List.of("USER_UPDATED")
		);

		auditLogService.record(acmeRealm.id(), null, "admin", AuditAction.USER_UPDATED, "USER", "u-1", null, null, null);

		// Wait for attempt 1 -> FAILED
		awaitCondition(() -> {
			List<WebhookDelivery> list = webhookService.findRecentDeliveries(acmeRealm.id());
			return !list.isEmpty() && list.getFirst().attemptCount() >= 1 && list.getFirst().status() == WebhookDeliveryStatus.FAILED;
		}, 5_000);

		WebhookDelivery afterFirst = webhookService.findRecentDeliveries(acmeRealm.id()).getFirst();
		assertThat(afterFirst.status()).isEqualTo(WebhookDeliveryStatus.FAILED);
		assertThat(afterFirst.lastHttpStatus()).isEqualTo(500);
		assertThat(afterFirst.nextAttemptAt()).isAfter(Instant.now().plusSeconds(10));

		// Fast-forward next_attempt_at for attempts 2 and 3 (max-attempts=3 -> DEAD)
		for (int expectedAttempt = 2; expectedAttempt <= 3; expectedAttempt++) {
			jdbcClient.sql("UPDATE webhook_deliveries SET next_attempt_at = now() - interval '1 second' WHERE id = :id")
					.param("id", afterFirst.id())
					.update();
			deliveryService.processDueBatch();
		}

		WebhookDelivery dead = webhookService.findRecentDeliveries(acmeRealm.id()).getFirst();
		assertThat(dead.status()).isEqualTo(WebhookDeliveryStatus.DEAD);
		assertThat(dead.attemptCount()).isEqualTo(3);

		// Fix endpoint and trigger manual Retry from Admin Console
		responseStatus.set(200);
		mockMvc.perform(post("/admin/realms/acme/webhooks/deliveries/" + dead.id() + "/retry")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/webhooks"));

		awaitCondition(() -> {
			List<WebhookDelivery> list = webhookService.findRecentDeliveries(acmeRealm.id());
			return !list.isEmpty() && list.getFirst().status() == WebhookDeliveryStatus.SUCCEEDED;
		}, 5_000);

		WebhookDelivery succeeded = webhookService.findRecentDeliveries(acmeRealm.id()).getFirst();
		assertThat(succeeded.status()).isEqualTo(WebhookDeliveryStatus.SUCCEEDED);
		assertThat(succeeded.lastHttpStatus()).isEqualTo(200);
		assertThat(succeeded.deliveredAt()).isNotNull();
		assertThat(created.webhook().id()).isEqualTo(succeeded.webhookId());
	}

	@Test
	void redirectResponseIsNeverFollowed() throws Exception {
		WebhookWithSecret created = webhookService.create(
				acmeRealm.id(),
				"Redirect Sink",
				"http://127.0.0.1:" + serverPort + "/redirect",
				true,
				List.of("LOGIN_SUCCESS")
		);

		WebhookDelivery pingResult = webhookService.sendTestPing(acmeRealm.id(), created.webhook().id(), "admin");
		assertThat(pingResult.status()).isEqualTo(WebhookDeliveryStatus.FAILED);
		assertThat(pingResult.lastHttpStatus()).isEqualTo(302);
		assertThat(pingResult.lastError()).contains("Redirects are not followed");
		assertThat(redirectTargetHits.get()).isZero();
	}

	@Test
	void rollbackDropsEnqueuedDelivery() {
		webhookService.create(
				acmeRealm.id(),
				"Rollback Sink",
				"http://127.0.0.1:" + serverPort + "/hook",
				true,
				List.of("*")
		);

		TransactionTemplate tx = new TransactionTemplate(transactionManager);
		tx.executeWithoutResult(status -> {
			auditLogService.record(acmeRealm.id(), null, "admin", AuditAction.USER_CREATED, "USER", "rolled-back", null, null, null);
			status.setRollbackOnly();
		});

		assertThat(webhookService.findRecentDeliveries(acmeRealm.id())).isEmpty();
		assertThat(capturedRequests).isEmpty();
	}

	@Test
	void crossRealmAccessIsRejected() throws Exception {
		Cookie adminCookie = loginAsMasterAdmin();

		WebhookWithSecret acmeWebhook = webhookService.create(
				acmeRealm.id(),
				"Acme Only",
				"http://127.0.0.1:" + serverPort + "/hook",
				true,
				List.of("USER_CREATED")
		);
		responseStatus.set(500);
		WebhookDelivery failedDelivery = webhookService.sendTestPing(acmeRealm.id(), acmeWebhook.webhook().id(), "admin");

		// Attempt to edit, rotate, ping, delete, or retry Acme's webhook/delivery under Globex realm -> 404
		mockMvc.perform(get("/admin/realms/globex/webhooks?edit=" + acmeWebhook.webhook().id())
						.cookie(adminCookie))
				.andExpect(status().isNotFound());

		mockMvc.perform(post("/admin/realms/globex/webhooks/" + acmeWebhook.webhook().id() + "/rotate-secret")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		mockMvc.perform(post("/admin/realms/globex/webhooks/" + acmeWebhook.webhook().id() + "/ping")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		mockMvc.perform(post("/admin/realms/globex/webhooks/" + acmeWebhook.webhook().id() + "/delete")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		mockMvc.perform(post("/admin/realms/globex/webhooks/deliveries/" + failedDelivery.id() + "/retry")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());
	}

	@Test
	void poisonPillCrashLoopIncrementsAttemptOnClaimAndTransitionsToDeadAndEnforcesRealmMutationGuard() {
		deliveryWorker.stop();
		try {
			WebhookWithSecret created = webhookService.create(
					acmeRealm.id(),
					"Poison Pill Sink",
					"http://127.0.0.1:" + serverPort + "/hook",
					true,
					List.of("USER_CREATED")
			);

			Instant t0 = Instant.now().minusSeconds(600);
			UUID deliveryId = UUID.randomUUID();
			deliveryRepository.insert(new WebhookDelivery(
					deliveryId,
					created.webhook().id(),
					acmeRealm.id(),
					UUID.randomUUID(),
					"USER_CREATED",
					"{\"poison\":true}",
					WebhookDeliveryStatus.PENDING,
					0,
					t0,
					null,
					null,
					null,
					t0
			));

			// Simulate 3 mid-delivery pod crashes (claim succeeds, mark* is never called, lease expires)
			for (int expectedAttempt = 1; expectedAttempt <= 3; expectedAttempt++) {
				Instant pollTime = t0.plusSeconds(expectedAttempt * 180L);
				List<WebhookDelivery> claimed = deliveryRepository.claimDueDeliveries(
						pollTime, pollTime.plusSeconds(120), 3, 10);
				assertThat(claimed).hasSize(1);
				assertThat(claimed.getFirst().id()).isEqualTo(deliveryId);
				assertThat(claimed.getFirst().attemptCount()).isEqualTo(expectedAttempt);
			}

			// Cross-realm markSucceeded / markFailedOrDead must NOT mutate acme's row
			deliveryRepository.markSucceeded(globexRealm.id(), deliveryId, 3, 200, Instant.now());
			deliveryRepository.markFailedOrDead(
					globexRealm.id(), deliveryId, WebhookDeliveryStatus.DEAD, 3, Instant.now(), 500, "wrong realm");
			WebhookDelivery untouched = deliveryRepository.findByRealmIdAndId(acmeRealm.id(), deliveryId).orElseThrow();
			assertThat(untouched.status()).isEqualTo(WebhookDeliveryStatus.PENDING);
			assertThat(untouched.attemptCount()).isEqualTo(3);

			// 4th poll after lease expiry transitions exhausted poison pill to DEAD and stops claiming it
			Instant afterThirdLease = t0.plusSeconds(4 * 180L);
			List<WebhookDelivery> fourthClaim = deliveryRepository.claimDueDeliveries(
					afterThirdLease, afterThirdLease.plusSeconds(120), 3, 10);
			assertThat(fourthClaim).isEmpty();

			WebhookDelivery dead = deliveryRepository.findByRealmIdAndId(acmeRealm.id(), deliveryId).orElseThrow();
			assertThat(dead.status()).isEqualTo(WebhookDeliveryStatus.DEAD);
			assertThat(dead.attemptCount()).isEqualTo(3);
			assertThat(dead.lastError()).contains("exceeded maximum attempts");
		}
		finally {
			deliveryWorker.start();
		}
	}

	@Test
	void workerLifecycleStopsAndRestartsCleanly() {
		assertThat(deliveryWorker.isRunning()).isTrue();
		deliveryWorker.stop();
		assertThat(deliveryWorker.isRunning()).isFalse();
		deliveryWorker.start();
		assertThat(deliveryWorker.isRunning()).isTrue();
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static void awaitCondition(java.util.function.BooleanSupplier condition, long timeoutMs) throws InterruptedException {
		long deadline = System.currentTimeMillis() + timeoutMs;
		while (System.currentTimeMillis() < deadline) {
			if (condition.getAsBoolean()) {
				return;
			}
			Thread.sleep(50);
		}
		assertThat(condition.getAsBoolean()).as("Condition not met within " + timeoutMs + " ms").isTrue();
	}

	private record CapturedRequest(
			String eventHeader,
			String deliveryHeader,
			String signatureHeader,
			String body
	) {
	}

}
