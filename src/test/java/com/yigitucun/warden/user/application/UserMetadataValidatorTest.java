package com.yigitucun.warden.user.application;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UserMetadataValidatorTest {

	@Test
	void normalizesBlankAndEmptyToEmptyObject() {
		assertThat(UserMetadataValidator.validateAndNormalize(null, "public_metadata")).isEqualTo("{}");
		assertThat(UserMetadataValidator.validateAndNormalize("   ", "public_metadata")).isEqualTo("{}");
		assertThat(UserMetadataValidator.validateAndNormalize("{}", "public_metadata")).isEqualTo("{}");
		assertThat(UserMetadataValidator.validateAndNormalizeMap(null, "public_metadata")).isEqualTo("{}");
		assertThat(UserMetadataValidator.validateAndNormalizeMap(Map.of(), "public_metadata")).isEqualTo("{}");
	}

	@Test
	void rejectsNonObjectAndMalformedJson() {
		for (String invalid : List.of("[]", "[1,2]", "\"hello\"", "42", "true", "null", "{bad json", "{\"a\":1,\"a\":2}")) {
			assertThatThrownBy(() -> UserMetadataValidator.validateAndNormalize(invalid, "public_metadata"))
					.isInstanceOf(UserMetadataValidationException.class);
		}
	}

	@Test
	void acceptsDepthFiveAndRejectsDepthSix() {
		String depth5 = """
				{"l2":{"l3":{"l4":{"l5":{"leaf":"ok"}}}}}
				""";
		assertThat(UserMetadataValidator.validateAndNormalize(depth5, "public_metadata"))
				.contains("\"leaf\":\"ok\"");

		String depth6 = """
				{"l2":{"l3":{"l4":{"l5":{"l6":{"leaf":"nope"}}}}}}
				""";
		assertThatThrownBy(() -> UserMetadataValidator.validateAndNormalize(depth6, "public_metadata"))
				.isInstanceOf(UserMetadataValidationException.class)
				.hasMessageContaining("nesting depth");
	}

	@Test
	void rejectsPayloadExceeding16Kb() {
		String oversized = "{\"blob\":\"" + "a".repeat(UserMetadataValidator.MAX_METADATA_BYTES) + "\"}";
		assertThatThrownBy(() -> UserMetadataValidator.validateAndNormalize(oversized, "private_metadata"))
				.isInstanceOf(UserMetadataValidationException.class)
				.hasMessageContaining("maximum allowed size");
	}

	@Test
	void diffsOnlyChangedTopLevelKeysWithoutValues() {
		String before = "{\"keep\":1,\"change\":\"old\",\"remove\":\"secret\"}";
		String after = "{\"keep\":1,\"change\":\"new\",\"add\":\"value\"}";
		assertThat(UserMetadataValidator.diffTopLevelKeys(before, after))
				.containsExactly("add", "change", "remove");
	}

	@Test
	void resolvesNestedDottedPathsSafely() {
		String json = "{\"tier\":\"pro\",\"billing\":{\"plan\":\"enterprise\",\"seats\":10},\"flag\":true,\"empty\":null}";
		assertThat(UserMetadataValidator.resolveDottedPath(json, "tier")).contains("pro");
		assertThat(UserMetadataValidator.resolveDottedPath(json, "billing.plan")).contains("enterprise");
		assertThat(UserMetadataValidator.resolveDottedPath(json, "billing.seats")).contains(10L);
		assertThat(UserMetadataValidator.resolveDottedPath(json, "flag")).contains(true);
		assertThat(UserMetadataValidator.resolveDottedPath(json, "empty")).isEmpty();
		assertThat(UserMetadataValidator.resolveDottedPath(json, "billing.missing")).isEmpty();
		assertThat(UserMetadataValidator.resolveDottedPath(json, "tier.nested")).isEmpty();
	}

}
