package com.yigitucun.warden.mfa.application;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.OptionalLong;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TotpServiceTest {

	// RFC 6238 Appendix B test seed: ASCII "12345678901234567890"
	private static final String RFC_6238_BASE32_SECRET =
			TotpService.encodeBase32("12345678901234567890".getBytes(StandardCharsets.US_ASCII));

	private final TotpService totpService = new TotpService();

	@Test
	void matchesRfc6238HmacSha1TestVectors() {
		// RFC 6238 Appendix B SHA1 8-digit vectors mod 10^6:
		// T=59 -> 94287082 -> 287082
		// T=1111111109 -> 07081804 -> 081804
		// T=1111111111 -> 14050471 -> 050471
		// T=1234567890 -> 89005924 -> 005924
		// T=2000000000 -> 69279037 -> 279037
		assertThat(totpService.generateCurrentCode(RFC_6238_BASE32_SECRET, Instant.ofEpochSecond(59L)))
				.isEqualTo("287082");
		assertThat(totpService.generateCurrentCode(RFC_6238_BASE32_SECRET, Instant.ofEpochSecond(1111111109L)))
				.isEqualTo("081804");
		assertThat(totpService.generateCurrentCode(RFC_6238_BASE32_SECRET, Instant.ofEpochSecond(1111111111L)))
				.isEqualTo("050471");
		assertThat(totpService.generateCurrentCode(RFC_6238_BASE32_SECRET, Instant.ofEpochSecond(1234567890L)))
				.isEqualTo("005924");
		assertThat(totpService.generateCurrentCode(RFC_6238_BASE32_SECRET, Instant.ofEpochSecond(2000000000L)))
				.isEqualTo("279037");
	}

	@Test
	void enforcesSkewWindowAndPreventsTimeStepReplay() {
		String secret = totpService.generateBase32Secret();
		assertThat(secret).hasSize(32).matches("^[A-Z2-7]+$");

		Instant t0 = Instant.ofEpochSecond(1_700_000_010L); // step 56666667
		long currentStep = totpService.timeStep(t0);

		String prevCode = totpService.generateCodeAtStep(secret, currentStep - 1);
		String currCode = totpService.generateCodeAtStep(secret, currentStep);
		String nextCode = totpService.generateCodeAtStep(secret, currentStep + 1);
		String tooOldCode = totpService.generateCodeAtStep(secret, currentStep - 2);
		String tooNewCode = totpService.generateCodeAtStep(secret, currentStep + 2);

		// Within ±1 step accepted when no prior step used
		assertThat(totpService.verifyCode(secret, prevCode, t0, null)).isEqualTo(OptionalLong.of(currentStep - 1));
		assertThat(totpService.verifyCode(secret, currCode, t0, null)).isEqualTo(OptionalLong.of(currentStep));
		assertThat(totpService.verifyCode(secret, nextCode, t0, null)).isEqualTo(OptionalLong.of(currentStep + 1));

		// Outside ±1 step rejected
		assertThat(totpService.verifyCode(secret, tooOldCode, t0, null)).isEmpty();
		assertThat(totpService.verifyCode(secret, tooNewCode, t0, null)).isEmpty();

		// Replay of currentStep or older step is rejected once lastUsedTimeStep == currentStep
		assertThat(totpService.verifyCode(secret, currCode, t0, currentStep)).isEmpty();
		assertThat(totpService.verifyCode(secret, prevCode, t0, currentStep)).isEmpty();

		// Newer step (currentStep + 1) is still accepted
		assertThat(totpService.verifyCode(secret, nextCode, t0, currentStep))
				.isEqualTo(OptionalLong.of(currentStep + 1));
	}

	@Test
	void buildsOtpAuthUriAndLocalSvgQrDataUri() {
		String uri = totpService.buildOtpAuthUri("Warden (acme)", "alice", RFC_6238_BASE32_SECRET);
		assertThat(uri)
				.startsWith("otpauth://totp/Warden%20%28acme%29:alice?")
				.contains("secret=" + RFC_6238_BASE32_SECRET)
				.contains("issuer=Warden%20%28acme%29")
				.contains("algorithm=SHA1&digits=6&period=30");

		String qrDataUri = totpService.generateQrCodeDataUri(uri);
		assertThat(qrDataUri).startsWith("data:image/svg+xml;base64,");
		String decodedSvg = new String(
				Base64.getDecoder().decode(qrDataUri.substring("data:image/svg+xml;base64,".length())),
				StandardCharsets.UTF_8
		);
		assertThat(decodedSvg).startsWith("<svg ").contains("<path d=\"M").endsWith("</svg>");
	}

}
