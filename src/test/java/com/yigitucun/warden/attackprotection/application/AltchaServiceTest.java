package com.yigitucun.warden.attackprotection.application;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;

class AltchaServiceTest {

	private static final byte[] TEST_KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
	private static final UUID REALM_ID = UUID.fromString("00000000-0000-0000-0000-0000000000aa");
	private static final UUID OTHER_REALM_ID = UUID.fromString("00000000-0000-0000-0000-0000000000bb");
	private static final Instant FIXED_NOW = Instant.parse("2026-12-25T12:00:00Z");

	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Test
	void generatesAndVerifiesValidSolutionAndRejectsReplay() {
		AltchaService service = new AltchaService(TEST_KEY, Clock.fixed(FIXED_NOW, ZoneOffset.UTC), new SecureRandom());
		RealmAttackProtection settings = altchaSettings(REALM_ID, 1_000, 300);

		AltchaService.AltchaChallenge challenge = service.generateChallenge(REALM_ID, TurnstileFlow.LOGIN, settings);
		assertThat(challenge.algorithm()).isEqualTo("SHA-256");
		assertThat(challenge.maxnumber()).isEqualTo(1_000);
		assertThat(challenge.salt()).contains("realm=" + REALM_ID).contains("flow=login");

		int solution = solve(service, challenge);
		String payload = service.encodeSolutionForTest(challenge, solution);

		assertThat(service.verify(settings, TurnstileFlow.LOGIN, payload, "127.0.0.1").allowed()).isTrue();
		// Replay of the exact same solved challenge must be rejected.
		TurnstileService.TurnstileVerificationResult replay =
				service.verify(settings, TurnstileFlow.LOGIN, payload, "127.0.0.1");
		assertThat(replay.allowed()).isFalse();
		assertThat(replay.failureReason()).isEqualTo("replay_detected");
	}

	@Test
	void rejectsTamperedSignatureExpiredWrongRealmAndWrongFlow() {
		AltchaService service = new AltchaService(TEST_KEY, Clock.fixed(FIXED_NOW, ZoneOffset.UTC), new SecureRandom());
		RealmAttackProtection settings = altchaSettings(REALM_ID, 1_000, 300);

		AltchaService.AltchaChallenge challenge = service.generateChallenge(REALM_ID, TurnstileFlow.LOGIN, settings);
		int solution = solve(service, challenge);
		String validPayload = service.encodeSolutionForTest(challenge, solution);

		// Tampered signature
		String tamperedSig = tamperSignature(validPayload);
		assertThat(service.verify(settings, TurnstileFlow.LOGIN, tamperedSig, "127.0.0.1").failureReason())
				.isEqualTo("invalid_signature");

		// Wrong realm
		RealmAttackProtection otherRealmSettings = altchaSettings(OTHER_REALM_ID, 1_000, 300);
		assertThat(service.verify(otherRealmSettings, TurnstileFlow.LOGIN, validPayload, "127.0.0.1").failureReason())
				.isEqualTo("realm_mismatch");

		// Wrong flow
		assertThat(service.verify(settings, TurnstileFlow.SIGNUP, validPayload, "127.0.0.1").failureReason())
				.isEqualTo("action_mismatch");

		// Wrong solution number
		String wrongNumber = service.encodeSolutionForTest(challenge, (solution + 1) % 1_001);
		assertThat(service.verify(settings, TurnstileFlow.LOGIN, wrongNumber, "127.0.0.1").failureReason())
				.isEqualTo("invalid_solution");

		// Expired challenge
		AltchaService laterService = new AltchaService(
				TEST_KEY,
				Clock.fixed(FIXED_NOW.plusSeconds(301), ZoneOffset.UTC),
				new SecureRandom()
		);
		assertThat(laterService.verify(settings, TurnstileFlow.LOGIN, validPayload, "127.0.0.1").failureReason())
				.isEqualTo("challenge_expired");
	}

	@Test
	void rejectsReencodedOrUppercasedReplayWhitespaceSignatureAndNonIntegralNumber() {
		AltchaService service = new AltchaService(TEST_KEY, Clock.fixed(FIXED_NOW, ZoneOffset.UTC), new SecureRandom());
		RealmAttackProtection settings = altchaSettings(REALM_ID, 1_000, 300);

		AltchaService.AltchaChallenge challenge = service.generateChallenge(REALM_ID, TurnstileFlow.LOGIN, settings);
		int solution = solve(service, challenge);
		String validPayload = service.encodeSolutionForTest(challenge, solution);

		// First valid verification succeeds
		assertThat(service.verify(settings, TurnstileFlow.LOGIN, validPayload, "127.0.0.1").allowed()).isTrue();

		// Uppercased signature + re-encoded JSON with extra whitespace/reordered keys must still hit replay cache
		String reencodedUpperSig = "{\n  \"signature\": \"" + challenge.signature().toUpperCase(java.util.Locale.ROOT)
				+ "\",\n  \"number\": " + solution
				+ ",\n  \"salt\": \"" + challenge.salt()
				+ "\",\n  \"challenge\": \"" + challenge.challenge()
				+ "\",\n  \"algorithm\": \"" + challenge.algorithm()
				+ "\"\n}";
		String reencodedUpperPayload = Base64.getEncoder().encodeToString(reencodedUpperSig.getBytes(StandardCharsets.UTF_8));
		TurnstileService.TurnstileVerificationResult replay =
				service.verify(settings, TurnstileFlow.LOGIN, reencodedUpperPayload, "127.0.0.1");
		assertThat(replay.allowed()).isFalse();
		assertThat(replay.failureReason()).isEqualTo("replay_detected");

		// Fresh challenge checks for whitespace-padded signature and non-integral numbers
		AltchaService.AltchaChallenge fresh = service.generateChallenge(REALM_ID, TurnstileFlow.LOGIN, settings);
		int freshSolution = solve(service, fresh);

		String paddedSigJson = "{\"algorithm\":\"" + fresh.algorithm()
				+ "\",\"challenge\":\"" + fresh.challenge()
				+ "\",\"number\":" + freshSolution
				+ ",\"salt\":\"" + fresh.salt()
				+ "\",\"signature\":\" " + fresh.signature() + " \"}";
		String paddedSigPayload = Base64.getEncoder().encodeToString(paddedSigJson.getBytes(StandardCharsets.UTF_8));
		assertThat(service.verify(settings, TurnstileFlow.LOGIN, paddedSigPayload, "127.0.0.1").failureReason())
				.isEqualTo("invalid_signature");

		String floatNumberJson = "{\"algorithm\":\"" + fresh.algorithm()
				+ "\",\"challenge\":\"" + fresh.challenge()
				+ "\",\"number\":" + freshSolution + ".0"
				+ ",\"salt\":\"" + fresh.salt()
				+ "\",\"signature\":\"" + fresh.signature() + "\"}";
		String floatNumberPayload = Base64.getEncoder().encodeToString(floatNumberJson.getBytes(StandardCharsets.UTF_8));
		assertThat(service.verify(settings, TurnstileFlow.LOGIN, floatNumberPayload, "127.0.0.1").failureReason())
				.isEqualTo("invalid_payload");

		String fracNumberJson = "{\"algorithm\":\"" + fresh.algorithm()
				+ "\",\"challenge\":\"" + fresh.challenge()
				+ "\",\"number\":" + freshSolution + ".5"
				+ ",\"salt\":\"" + fresh.salt()
				+ "\",\"signature\":\"" + fresh.signature() + "\"}";
		String fracNumberPayload = Base64.getEncoder().encodeToString(fracNumberJson.getBytes(StandardCharsets.UTF_8));
		assertThat(service.verify(settings, TurnstileFlow.LOGIN, fracNumberPayload, "127.0.0.1").failureReason())
				.isEqualTo("invalid_payload");
	}

	@Test
	void selfTestSucceedsLocallyWithoutExternalCalls() {
		AltchaService service = new AltchaService(TEST_KEY, Clock.fixed(FIXED_NOW, ZoneOffset.UTC), new SecureRandom());
		RealmAttackProtection settings = altchaSettings(REALM_ID, 1_000, 300);
		BotDetectionProviderVerifier.BotProviderTestResult result = service.testConfiguration(settings);
		assertThat(result.reachable()).isTrue();
		assertThat(result.validCredentials()).isTrue();
	}

	@Test
	void verifiesChallengesIssuedUnderPreviousMasterKeyDuringRotationAndRejectsAfterRemoval() {
		byte[] masterKey1 = new byte[32];
		byte[] masterKey2 = new byte[32];
		new SecureRandom().nextBytes(masterKey1);
		new SecureRandom().nextBytes(masterKey2);

		Clock fixedClock = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
		KeyEncryptionService k1Only = KeyEncryptionService.fromKeyring("k1", masterKey1, Map.of());
		KeyEncryptionService k2WithK1 = KeyEncryptionService.fromKeyring("k2", masterKey2, Map.of("k1", masterKey1));
		KeyEncryptionService k2Only = KeyEncryptionService.fromKeyring("k2", masterKey2, Map.of());

		AltchaService serviceK1 = new AltchaService(k1Only, fixedClock, new SecureRandom());
		AltchaService serviceK2WithK1 = new AltchaService(k2WithK1, fixedClock, new SecureRandom());
		AltchaService serviceK2Only = new AltchaService(k2Only, fixedClock, new SecureRandom());

		RealmAttackProtection settings = altchaSettings(REALM_ID, 1_000, 300);

		// 1. Challenge generated under k1 verifies cleanly on rotated node (k2 active, k1 previous)
		AltchaService.AltchaChallenge challengeFromK1 = serviceK1.generateChallenge(REALM_ID, TurnstileFlow.LOGIN, settings);
		String payloadFromK1 = serviceK1.encodeSolutionForTest(challengeFromK1, solve(serviceK1, challengeFromK1));
		assertThat(serviceK2WithK1.verify(settings, TurnstileFlow.LOGIN, payloadFromK1, "127.0.0.1").allowed()).isTrue();

		// Replay of the k1-signed challenge is still rejected on k2+k1 node
		assertThat(serviceK2WithK1.verify(settings, TurnstileFlow.LOGIN, payloadFromK1, "127.0.0.1").failureReason())
				.isEqualTo("replay_detected");

		// 2. New challenges generated under k2+k1 are signed with active k2 and verify on k2-only
		AltchaService.AltchaChallenge challengeFromK2 = serviceK2WithK1.generateChallenge(REALM_ID, TurnstileFlow.LOGIN, settings);
		String payloadFromK2 = serviceK2WithK1.encodeSolutionForTest(challengeFromK2, solve(serviceK2WithK1, challengeFromK2));
		assertThat(serviceK2Only.verify(settings, TurnstileFlow.LOGIN, payloadFromK2, "127.0.0.1").allowed()).isTrue();

		// 3. Once k1 is removed from previous keys, a fresh k1 challenge is rejected
		AltchaService.AltchaChallenge anotherK1 = serviceK1.generateChallenge(REALM_ID, TurnstileFlow.LOGIN, settings);
		String anotherPayloadK1 = serviceK1.encodeSolutionForTest(anotherK1, solve(serviceK1, anotherK1));
		assertThat(serviceK2Only.verify(settings, TurnstileFlow.LOGIN, anotherPayloadK1, "127.0.0.1").failureReason())
				.isEqualTo("invalid_signature");
	}

	private int solve(AltchaService service, AltchaService.AltchaChallenge challenge) {
		for (int i = 0; i <= challenge.maxnumber(); i++) {
			if (service.sha256Hex(challenge.salt() + i).equals(challenge.challenge())) {
				return i;
			}
		}
		throw new AssertionError("Failed to solve challenge within maxnumber");
	}

	private String tamperSignature(String payload) {
		byte[] decoded = Base64.getDecoder().decode(payload);
		JsonNode tree = this.jsonMapper.readTree(decoded);
		ObjectNode obj = (ObjectNode) tree;
		String sig = obj.get("signature").asString();
		String flipped = (sig.startsWith("0") ? "1" : "0") + sig.substring(1);
		obj.put("signature", flipped);
		return Base64.getEncoder().encodeToString(
				this.jsonMapper.writeValueAsString(obj).getBytes(StandardCharsets.UTF_8));
	}

	private static RealmAttackProtection altchaSettings(UUID realmId, int difficulty, int ttlSeconds) {
		return RealmAttackProtection.defaults(realmId).withBotDetection(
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
				difficulty,
				ttlSeconds,
				FIXED_NOW
		);
	}

}
