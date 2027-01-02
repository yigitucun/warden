package com.yigitucun.warden.oauth2;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.oauth2.infrastructure.WardenJwtAssertionReplayCache;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.retention.application.DataRetentionResult;
import com.yigitucun.warden.retention.application.DataRetentionService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class PrivateKeyJwtReplayIntegrationTest extends AbstractIntegrationTest {

	private static final String CLIENT_ASSERTION_TYPE_JWT_BEARER =
			"urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private RealmService realmService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private OAuth2ClientCredentialService clientCredentialService;

	@Autowired
	private DataRetentionService dataRetentionService;

	private final List<Realm> createdRealms = new ArrayList<>();

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM oauth2_client_assertion_jtis").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		for (Realm realm : this.createdRealms) {
			this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
					.param("realmId", realm.id())
					.update();
			this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId")
					.param("realmId", realm.id())
					.update();
			this.clientService.findAllByRealm(realm.id())
					.forEach(client -> this.clientService.delete(realm.id(), client.id()));
			this.realmService.delete(realm.id());
		}
		this.createdRealms.clear();
	}

	@Test
	void rejectsReplayedJtiHashesInPostgresPreservesCrossRealmIsolationAndSkipsInvalidAssertions() throws Exception {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realmA = createRealm("pjwt-a-" + suffix);
		Realm realmB = createRealm("pjwt-b-" + suffix);

		RSAKey rsaKey = generateRsaJwk("pjwt-key-" + suffix);
		String sharedClientId = "shared-jwt-client";
		createPrivateKeyJwtClient(realmA, sharedClientId, rsaKey);
		createPrivateKeyJwtClient(realmB, sharedClientId, rsaKey);

		String audienceA = "http://localhost/realms/" + realmA.name();
		String audienceB = "http://localhost/realms/" + realmB.name();
		// Long JTI (> 2 KB) ensures SHA-256 hashing keeps index compact and raw JTI is never stored or leaked.
		String sharedJti = "sensitive-jti-token-" + suffix + "-" + "a".repeat(2048);

		String assertionA = signRsaAssertion(rsaKey, sharedClientId, audienceA, sharedJti, Instant.now().plusSeconds(120));
		String assertionB = signRsaAssertion(rsaKey, sharedClientId, audienceB, sharedJti, Instant.now().plusSeconds(120));

		// 1. First use in Realm A succeeds
		this.mockMvc.perform(post("/realms/" + realmA.name() + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", sharedClientId)
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", assertionA)
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		// 2. Immediate replay in Realm A is rejected without leaking raw JTI
		MvcResult replayResult = this.mockMvc.perform(post("/realms/" + realmA.name() + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", sharedClientId)
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", assertionA)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")))
				.andReturn();
		assertThat(replayResult.getResponse().getContentAsString()).doesNotContain("sensitive-jti-token");

		// 3. Cross-realm isolation: identical (client_id, jti) succeeds in Realm B and then rejects its own replay
		this.mockMvc.perform(post("/realms/" + realmB.name() + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", sharedClientId)
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", assertionB)
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		this.mockMvc.perform(post("/realms/" + realmB.name() + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", sharedClientId)
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", assertionB)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		// 4. Verify stored rows use 64-char SHA-256 hex digest only
		List<String> storedHashes = this.jdbcClient.sql("""
				SELECT jti_hash
				FROM oauth2_client_assertion_jtis
				WHERE realm_id IN (:realmA, :realmB)
				""")
				.param("realmA", realmA.id())
				.param("realmB", realmB.id())
				.query(String.class)
				.list();
		assertThat(storedHashes).hasSize(2);
		assertThat(storedHashes).allSatisfy(hash -> assertThat(hash).matches("^[0-9a-f]{64}$"));
		assertThat(storedHashes.get(0)).isEqualTo(storedHashes.get(1));

		// 5. Invalid assertion (wrong audience) fails validation before touching the replay table
		String wrongAudJti = "wrong-aud-jti-" + suffix;
		String wrongAudAssertion = signRsaAssertion(
				rsaKey, sharedClientId, "https://wrong.example.com/token", wrongAudJti, Instant.now().plusSeconds(120));
		this.mockMvc.perform(post("/realms/" + realmA.name() + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", sharedClientId)
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", wrongAudAssertion)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized());

		Long totalRowsForRealmA = this.jdbcClient.sql(
				"SELECT COUNT(*) FROM oauth2_client_assertion_jtis WHERE realm_id = :realmId")
				.param("realmId", realmA.id())
				.query(Long.class)
				.single();
		assertThat(totalRowsForRealmA).isEqualTo(1L);
	}

	@Test
	void rejectsPrivateKeyJwtMissingOrBlankJtiWithoutWritingReplayRow() throws Exception {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = createRealm("pjwt-nojti-" + suffix);
		RSAKey rsaKey = generateRsaJwk("pjwt-nojti-key-" + suffix);
		String clientId = "nojti-client";
		createPrivateKeyJwtClient(realm, clientId, rsaKey);

		String audience = "http://localhost/realms/" + realm.name();
		String missingJtiAssertion = signRsaAssertion(rsaKey, clientId, audience, null, Instant.now().plusSeconds(120));
		String blankJtiAssertion = signRsaAssertion(rsaKey, clientId, audience, "   ", Instant.now().plusSeconds(120));

		this.mockMvc.perform(post("/realms/" + realm.name() + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", clientId)
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", missingJtiAssertion)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		this.mockMvc.perform(post("/realms/" + realm.name() + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", clientId)
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", blankJtiAssertion)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		Long rows = this.jdbcClient.sql(
				"SELECT COUNT(*) FROM oauth2_client_assertion_jtis WHERE realm_id = :realmId")
				.param("realmId", realm.id())
				.query(Long.class)
				.single();
		assertThat(rows).isZero();
	}

	@Test
	void enforcesReplayAcrossSeparateServiceInstancesAndAllowsReuseAfterExpiryBeforeRetentionPurge() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realmA = createRealm("pjwt-ha-a-" + suffix);
		Realm realmB = createRealm("pjwt-ha-b-" + suffix);

		Instant t0 = Instant.parse("2026-12-31T01:00:00Z");
		MutableClock sharedClock = new MutableClock(t0);

		// Two independent instances simulating two separate application nodes sharing PostgreSQL
		WardenJwtAssertionReplayCache nodeA = new WardenJwtAssertionReplayCache(this.jdbcClient, sharedClock);
		WardenJwtAssertionReplayCache nodeB = new WardenJwtAssertionReplayCache(this.jdbcClient, sharedClock);

		String jti = "multi-node-jti-" + suffix;
		Instant firstExpiry = t0.plusSeconds(60);

		// Node A accepts first presentation; Node B immediately rejects replay
		assertThat(nodeA.markIfUnused(realmA.id(), "client-1", jti, firstExpiry)).isTrue();
		assertThat(nodeB.markIfUnused(realmA.id(), "client-1", jti, firstExpiry)).isFalse();

		// Same JTI on another client or another realm is isolated
		assertThat(nodeB.markIfUnused(realmA.id(), "client-2", jti, firstExpiry)).isTrue();
		assertThat(nodeB.markIfUnused(realmB.id(), "client-1", jti, firstExpiry)).isTrue();

		// Still rejected just before expiry
		sharedClock.set(t0.plusSeconds(59));
		assertThat(nodeB.markIfUnused(realmA.id(), "client-1", jti, t0.plusSeconds(120))).isFalse();

		// Once expired (even before retention purge deletes the row), atomic upsert allows reuse and blocks replay again
		sharedClock.set(t0.plusSeconds(60));
		assertThat(nodeB.markIfUnused(realmA.id(), "client-1", jti, t0.plusSeconds(180))).isTrue();
		assertThat(nodeA.markIfUnused(realmA.id(), "client-1", jti, t0.plusSeconds(180))).isFalse();
	}

	@Test
	void purgesExpiredJtisViaDataRetentionServiceWhilePreservingActiveRows() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = createRealm("pjwt-ret-" + suffix);

		Instant now = Instant.now();
		String expiredHash = "a".repeat(64);
		String activeHash = "b".repeat(64);

		this.jdbcClient.sql("""
				INSERT INTO oauth2_client_assertion_jtis (realm_id, client_id, jti_hash, expires_at, created_at)
				VALUES (:realmId, 'client-ret', :jtiHash, :expiresAt, :createdAt)
				""")
				.param("realmId", realm.id())
				.param("jtiHash", expiredHash)
				.param("expiresAt", Timestamp.from(now.minusSeconds(120)))
				.param("createdAt", Timestamp.from(now.minusSeconds(300)))
				.update();

		this.jdbcClient.sql("""
				INSERT INTO oauth2_client_assertion_jtis (realm_id, client_id, jti_hash, expires_at, created_at)
				VALUES (:realmId, 'client-ret', :jtiHash, :expiresAt, :createdAt)
				""")
				.param("realmId", realm.id())
				.param("jtiHash", activeHash)
				.param("expiresAt", Timestamp.from(now.plusSeconds(300)))
				.param("createdAt", Timestamp.from(now))
				.update();

		DataRetentionResult result = this.dataRetentionService.runCleanup();

		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.oauth2ClientAssertionJtisDeleted()).isGreaterThanOrEqualTo(1);

		List<String> remainingHashes = this.jdbcClient.sql("""
				SELECT jti_hash
				FROM oauth2_client_assertion_jtis
				WHERE realm_id = :realmId
				""")
				.param("realmId", realm.id())
				.query(String.class)
				.list();
		assertThat(remainingHashes).containsExactly(activeHash);

		// Confirm V55 retention index exists
		Long indexCount = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM pg_indexes
				WHERE schemaname = current_schema()
				  AND indexname = 'idx_oauth2_client_assertion_jtis_expires_at'
				""")
				.query(Long.class)
				.single();
		assertThat(indexCount).isEqualTo(1L);
	}

	@Test
	void concurrentReplaysAllowExactlyOneWinnerForBothFreshInsertAndExpiredOverwrite() throws Exception {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = createRealm("pjwt-race-" + suffix);

		int threadCount = 8;
		Instant now = Instant.now();
		String freshJti = "concurrent-fresh-jti-" + suffix;

		int freshWinners = runConcurrentRace(threadCount, () -> {
			WardenJwtAssertionReplayCache pod = new WardenJwtAssertionReplayCache(
					this.jdbcClient, Clock.fixed(now, ZoneOffset.UTC));
			return pod.markIfUnused(realm.id(), "race-client", freshJti, now.plusSeconds(120));
		});
		assertThat(freshWinners).isEqualTo(1);

		// Now advance past expiry and race again on the existing expired row
		Instant afterExpiry = now.plusSeconds(180);
		int overwriteWinners = runConcurrentRace(threadCount, () -> {
			WardenJwtAssertionReplayCache pod = new WardenJwtAssertionReplayCache(
					this.jdbcClient, Clock.fixed(afterExpiry, ZoneOffset.UTC));
			return pod.markIfUnused(realm.id(), "race-client", freshJti, afterExpiry.plusSeconds(120));
		});
		assertThat(overwriteWinners).isEqualTo(1);
	}

	private static int runConcurrentRace(int threadCount, java.util.concurrent.Callable<Boolean> action) throws Exception {
		CyclicBarrier barrier = new CyclicBarrier(threadCount);
		ExecutorService executor = Executors.newFixedThreadPool(threadCount);
		try {
			List<Future<Boolean>> futures = new ArrayList<>(threadCount);
			for (int i = 0; i < threadCount; i++) {
				futures.add(executor.submit(() -> {
					barrier.await(10, TimeUnit.SECONDS);
					return action.call();
				}));
			}
			int winners = 0;
			for (Future<Boolean> future : futures) {
				if (Boolean.TRUE.equals(future.get(15, TimeUnit.SECONDS))) {
					winners++;
				}
			}
			return winners;
		}
		finally {
			executor.shutdownNow();
			executor.awaitTermination(5, TimeUnit.SECONDS);
		}
	}

	private Realm createRealm(String slug) {
		Realm realm = this.realmService.create(slug, "Realm " + slug);
		this.createdRealms.add(realm);
		return realm;
	}

	private void createPrivateKeyJwtClient(Realm realm, String clientId, RSAKey rsaKey) {
		OAuth2Client client = this.clientService.create(
				realm.id(),
				clientId,
				new OAuth2ClientSettings(
						"JWT Client " + clientId,
						List.of(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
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
						"RS256",
						null
				)
		).client();
		this.clientCredentialService.addPublicJwk(
				realm.id(),
				client.id(),
				"RSA Key",
				rsaKey.toPublicJWK().toJSONString(),
				"never",
				"admin"
		);
	}

	private static RSAKey generateRsaJwk(String kid) throws Exception {
		KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
		kpg.initialize(2048);
		KeyPair pair = kpg.generateKeyPair();
		return new RSAKey.Builder((RSAPublicKey) pair.getPublic())
				.privateKey((RSAPrivateKey) pair.getPrivate())
				.keyID(kid)
				.build();
	}

	private static String signRsaAssertion(
			RSAKey rsaKey,
			String clientId,
			String audience,
			String jti,
			Instant expiresAt
	) throws Exception {
		SignedJWT jwt = new SignedJWT(
				new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.getKeyID()).build(),
				new JWTClaimsSet.Builder()
						.issuer(clientId)
						.subject(clientId)
						.audience(audience)
						.jwtID(jti)
						.issueTime(new Date())
						.expirationTime(Date.from(expiresAt))
						.build()
		);
		jwt.sign(new RSASSASigner(rsaKey));
		return jwt.serialize();
	}

	private static final class MutableClock extends Clock {

		private final AtomicReference<Instant> current;

		private MutableClock(Instant initial) {
			this.current = new AtomicReference<>(initial);
		}

		void set(Instant instant) {
			this.current.set(instant);
		}

		@Override
		public ZoneId getZone() {
			return ZoneOffset.UTC;
		}

		@Override
		public Clock withZone(ZoneId zone) {
			return this;
		}

		@Override
		public Instant instant() {
			return this.current.get();
		}

	}

}
