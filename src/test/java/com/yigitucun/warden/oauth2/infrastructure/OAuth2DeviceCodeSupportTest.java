package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Locale;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class OAuth2DeviceCodeSupportTest {

	@Test
	void generateUserCodeProducesUnambiguousFormattedCodes() {
		for (int i = 0; i < 500; i++) {
			String code = OAuth2DeviceCodeSupport.generateUserCode();
			assertThat(code).matches("^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$");
			assertThat(code).doesNotContain("0", "O", "1", "I", "L");
		}
	}

	@Test
	void normalizeUserCodeHandlesLowercaseSpacesAndHyphensUnderRootLocale() {
		Locale original = Locale.getDefault();
		Locale.setDefault(Locale.forLanguageTag("tr-TR"));
		try {
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("abcd-efgh")).isEqualTo("ABCD-EFGH");
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("abcd efgh")).isEqualTo("ABCD-EFGH");
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("  wxyz2345  ")).isEqualTo("WXYZ-2345");
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("ab-cd-ef-gh")).isEqualTo("ABCD-EFGH");

			// Disallowed ambiguous characters & invalid lengths are rejected cleanly.
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("0000-0000")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("OOOO-OOOO")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("1111-1111")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("IIII-IIII")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("LLLL-LLLL")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("ABCD-EFG")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("ABCD-EFGHJ")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode("   ")).isNull();
			assertThat(OAuth2DeviceCodeSupport.normalizeUserCode(null)).isNull();
		}
		finally {
			Locale.setDefault(original);
		}
	}

}
