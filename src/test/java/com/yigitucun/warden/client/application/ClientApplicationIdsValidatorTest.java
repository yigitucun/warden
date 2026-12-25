package com.yigitucun.warden.client.application;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientApplicationIdsValidatorTest {

	@Test
	void normalizesValidIosAndAndroidIdentifiers() {
		assertThat(ClientApplicationIdsValidator.normalizeIosTeamId("  ABCDE12345  "))
				.isEqualTo("ABCDE12345");
		assertThat(ClientApplicationIdsValidator.normalizeIosBundleId("  com.example.my-app  "))
				.isEqualTo("com.example.my-app");
		assertThat(ClientApplicationIdsValidator.normalizeAndroidPackageName("  com.example.my_app2  "))
				.isEqualTo("com.example.my_app2");
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { "   ", "\t\n" })
	void blankOrNullValuesNormalizeToNull(String raw) {
		assertThat(ClientApplicationIdsValidator.normalizeIosTeamId(raw)).isNull();
		assertThat(ClientApplicationIdsValidator.normalizeIosBundleId(raw)).isNull();
		assertThat(ClientApplicationIdsValidator.normalizeAndroidPackageName(raw)).isNull();
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(raw)).isNull();
	}

	@Test
	void normalizesSingleMultilineAndCommaSeparatedFingerprints() {
		String fp1 = fingerprint(0x0a);
		String fp2 = fingerprint(0xbb);
		String fp3 = fingerprint(0x1f);

		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(" " + fp1.toLowerCase(Locale.ROOT) + " "))
				.isEqualTo(fp1);
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(
				fp1.toLowerCase(Locale.ROOT) + "\r\n  \n" + fp2 + "\n" + fp3.toLowerCase(Locale.ROOT)
		)).isEqualTo(fp1 + "\n" + fp2 + "\n" + fp3);
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(
				fp1 + ", " + fp2.toLowerCase(Locale.ROOT) + " , , " + fp3
		)).isEqualTo(fp1 + "\n" + fp2 + "\n" + fp3);
	}

	@Test
	void deduplicatesFingerprintsPreservingOrderAndUppercases() {
		String fp1 = fingerprint(0xaa);
		String fp2 = fingerprint(0xbc);
		String fp3 = fingerprint(0xde);

		String raw = fp2.toLowerCase(Locale.ROOT) + "\n" + fp1 + "," + fp2 + "\n" + fp3.toLowerCase(Locale.ROOT) + "\n" + fp1.toLowerCase(Locale.ROOT);
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(raw))
				.isEqualTo(fp2 + "\n" + fp1 + "\n" + fp3);
	}

	@Test
	void enforcesMaxTwentyUniqueFingerprints() {
		List<String> twentyUnique = new ArrayList<>();
		for (int i = 0; i < 20; i++) {
			twentyUnique.add(fingerprint(i));
		}
		String expected = String.join("\n", twentyUnique);
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(twentyUnique))
				.isEqualTo(expected);

		List<String> twentyUniqueWithDuplicates = new ArrayList<>(twentyUnique);
		twentyUniqueWithDuplicates.add(fingerprint(0).toLowerCase(Locale.ROOT));
		twentyUniqueWithDuplicates.add(fingerprint(19));
		twentyUniqueWithDuplicates.add("   ");
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(twentyUniqueWithDuplicates))
				.isEqualTo(expected);

		List<String> twentyOneUnique = new ArrayList<>(twentyUnique);
		twentyOneUnique.add(fingerprint(20));
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(twentyOneUnique))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Android SHA-256 fingerprints must not exceed 20 entries");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"abcde12345",
			"ABCDE1234",
			"ABCDE123456",
			"ABCD-12345"
	})
	void rejectsMalformedIosTeamIds(String raw) {
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeIosTeamId(raw))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("iOS Team ID must be 10 uppercase alphanumeric characters");
	}

	@Test
	void rejectsOverlengthIosTeamId() {
		String tooLong = "A".repeat(ClientApplicationIdsValidator.MAX_IOS_TEAM_ID_LENGTH + 1);
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeIosTeamId(tooLong))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("iOS Team ID must be 10 uppercase alphanumeric characters");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"comexampleapp",
			"com.example_app",
			".com.example.app",
			"com.example.app.",
			"com..example.app"
	})
	void rejectsMalformedIosBundleIds(String raw) {
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeIosBundleId(raw))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("iOS Bundle ID must be a valid reverse-DNS identifier (e.g. com.example.app)");
	}

	@Test
	void rejectsOverlengthIosBundleId() {
		String tooLong = "a." + "b".repeat(ClientApplicationIdsValidator.MAX_BUNDLE_OR_PACKAGE_LENGTH);
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeIosBundleId(tooLong))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("iOS Bundle ID must be a valid reverse-DNS identifier (e.g. com.example.app)");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"comexampleapp",
			"com.example-app",
			"1com.example.app",
			"com.2example.app",
			".com.example.app",
			"com.example.app."
	})
	void rejectsMalformedAndroidPackageNames(String raw) {
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeAndroidPackageName(raw))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Android package name must be a valid Java/Android package (e.g. com.example.app)");
	}

	@Test
	void rejectsOverlengthAndroidPackageName() {
		String tooLong = "a." + "b".repeat(ClientApplicationIdsValidator.MAX_BUNDLE_OR_PACKAGE_LENGTH);
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeAndroidPackageName(tooLong))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Android package name must be a valid Java/Android package (e.g. com.example.app)");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"AA:AA:AA",
			"GG:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA",
			"AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA"
	})
	void rejectsMalformedFingerprints(String raw) {
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(raw))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Android SHA-256 fingerprint must be 32 colon-separated hex bytes");
	}

	@Test
	void rejectsNullAndCommaContainingEntriesInFingerprintList() {
		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(
				Arrays.asList(fingerprint(1), null)
		))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Android SHA-256 fingerprint must be 32 colon-separated hex bytes");

		assertThatThrownBy(() -> ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(
				List.of(fingerprint(1) + "," + fingerprint(2))
		))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Android SHA-256 fingerprint must be 32 colon-separated hex bytes");
	}

	@Test
	void normalizesEmptyOrBlankOnlyFingerprintListToNull() {
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints((List<String>) null)).isNull();
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(List.of())).isNull();
		assertThat(ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(List.of(" ", "\t"))).isNull();
	}

	@Test
	void toFingerprintListHandlesNullBlankSingleAndMultiline() {
		String fp1 = fingerprint(1);
		String fp2 = fingerprint(2);

		assertThat(ClientApplicationIdsValidator.toFingerprintList(null)).isEmpty();
		assertThat(ClientApplicationIdsValidator.toFingerprintList("   ")).isEmpty();
		assertThat(ClientApplicationIdsValidator.toFingerprintList(fp1)).containsExactly(fp1);
		assertThat(ClientApplicationIdsValidator.toFingerprintList(" " + fp1 + " \r\n\n " + fp2 + " "))
				.containsExactly(fp1, fp2);
	}

	@Test
	void validateReturnsNormalizedRecord() {
		String fp = fingerprint(0xab);
		ClientApplicationIdsValidator.NormalizedApplicationIds result = ClientApplicationIdsValidator.validate(
				" TEAM123456 ",
				" com.example.ios ",
				" com.example.android ",
				" " + fp.toLowerCase(Locale.ROOT) + " "
		);

		assertThat(result).isEqualTo(new ClientApplicationIdsValidator.NormalizedApplicationIds(
				"TEAM123456",
				"com.example.ios",
				"com.example.android",
				fp
		));
	}

	private static String fingerprint(int byteValue) {
		String hex = String.format(Locale.ROOT, "%02X", byteValue);
		return String.join(":", Collections.nCopies(32, hex));
	}

}
