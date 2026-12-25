package com.yigitucun.warden.attackprotection.application;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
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
