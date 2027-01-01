package com.yigitucun.warden.user.application;

import java.util.Locale;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class UserIdentifierNormalizerTest {

	@Test
	void normalizeEmailHandlesNullBlankWhitespaceAndLowercasing() {
		assertThat(UserIdentifierNormalizer.normalizeEmail(null)).isNull();
		assertThat(UserIdentifierNormalizer.normalizeEmail("")).isNull();
		assertThat(UserIdentifierNormalizer.normalizeEmail("   \t\r\n  ")).isNull();
		assertThat(UserIdentifierNormalizer.normalizeEmail("  Alice.Smith@Example.COM  "))
				.isEqualTo("alice.smith@example.com");
	}

	@Test
	void normalizeUsernameTrimsAndPreservesCasing() {
		assertThat(UserIdentifierNormalizer.normalizeUsername(null)).isNull();
		assertThat(UserIdentifierNormalizer.normalizeUsername("")).isNull();
		assertThat(UserIdentifierNormalizer.normalizeUsername(" \t \n ")).isNull();
		assertThat(UserIdentifierNormalizer.normalizeUsername("  Alice.Smith  "))
				.isEqualTo("Alice.Smith");
	}

	@Test
	void normalizeUsernameLowercaseHandlesNullBlankAndLowercases() {
		assertThat(UserIdentifierNormalizer.normalizeUsernameLowercase(null)).isNull();
		assertThat(UserIdentifierNormalizer.normalizeUsernameLowercase("")).isNull();
		assertThat(UserIdentifierNormalizer.normalizeUsernameLowercase("   ")).isNull();
		assertThat(UserIdentifierNormalizer.normalizeUsernameLowercase("  Admin.User  "))
				.isEqualTo("admin.user");
	}

	@Test
	void usesLocaleRootSafelyUnderTurkishDefaultLocale() {
		Locale previous = Locale.getDefault();
		Locale.setDefault(Locale.forLanguageTag("tr-TR"));
		try {
			assertThat(UserIdentifierNormalizer.normalizeEmail("  INFO@IDENTITY.EXAMPLE.COM  "))
					.isEqualTo("info@identity.example.com");
			assertThat(UserIdentifierNormalizer.normalizeUsernameLowercase("  ADMIN_ID  "))
					.isEqualTo("admin_id");
			assertThat(UserIdentifierNormalizer.normalizeEmail("  İSTANBUL@EXAMPLE.COM  "))
					.isEqualTo("i\u0307stanbul@example.com");
		}
		finally {
			Locale.setDefault(previous);
		}
	}

}
