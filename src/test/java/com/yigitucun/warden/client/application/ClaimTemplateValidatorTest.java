package com.yigitucun.warden.client.application;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.yigitucun.warden.client.domain.ClaimTemplateCodec;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClaimTemplateValidatorTest {

	@Test
	void validatesAndRoundTripsValidRules() {
		List<ClaimTemplateRule> rules = List.of(
				new ClaimTemplateRule("plan", ClaimTemplateSource.USER_PUBLIC_METADATA, "billing.plan", null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("stripe_id", ClaimTemplateSource.USER_PRIVATE_METADATA, "stripe.customer_id", null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("tenant_type", ClaimTemplateSource.STATIC, null, "b2b", ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("is_internal", ClaimTemplateSource.STATIC, null, Boolean.TRUE, ClaimTemplateTarget.ID_TOKEN),
				new ClaimTemplateRule("app_roles", ClaimTemplateSource.USER_ROLES, null, null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("app_perms", ClaimTemplateSource.USER_PERMISSIONS, null, null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("app_groups", ClaimTemplateSource.USER_GROUPS, null, null, ClaimTemplateTarget.ID_TOKEN),
				new ClaimTemplateRule("contact_email", ClaimTemplateSource.USER_EMAIL, null, null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("handle", ClaimTemplateSource.USER_USERNAME, null, null, ClaimTemplateTarget.ID_TOKEN),
				new ClaimTemplateRule("tenant_id", ClaimTemplateSource.ORGANIZATION_ID, null, null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("tenant_slug", ClaimTemplateSource.ORGANIZATION_SLUG, null, null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("tenant_roles", ClaimTemplateSource.ORGANIZATION_ROLE, null, null, ClaimTemplateTarget.ACCESS_TOKEN)
		);

		List<ClaimTemplateRule> validated = ClaimTemplateValidator.validate(rules);
		String json = ClaimTemplateCodec.toJson(validated);
		assertThat(ClaimTemplateCodec.fromJson(json)).isEqualTo(validated);
	}

	@Test
	void rejectsAllReservedClaimsCaseInsensitively() {
		for (String reserved : ClaimTemplateRule.RESERVED_CLAIMS) {
			ClaimTemplateRule rule = new ClaimTemplateRule(
					reserved, ClaimTemplateSource.STATIC, null, "evil", ClaimTemplateTarget.ACCESS_TOKEN);
			assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(rule)))
					.isInstanceOf(ClaimTemplateValidationException.class)
					.hasMessageContaining("reserved");

			ClaimTemplateRule upper = new ClaimTemplateRule(
					reserved.toUpperCase(Locale.ROOT), ClaimTemplateSource.STATIC, null, "evil", ClaimTemplateTarget.BOTH);
			assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(upper)))
					.isInstanceOf(ClaimTemplateValidationException.class)
					.hasMessageContaining("reserved");
		}
	}

	@Test
	void rejectsMoreThanMaxRulesPerClient() {
		List<ClaimTemplateRule> tooMany = new ArrayList<>();
		for (int i = 0; i <= ClaimTemplateValidator.MAX_RULES_PER_CLIENT; i++) {
			tooMany.add(new ClaimTemplateRule(
					"claim_" + i, ClaimTemplateSource.STATIC, null, "v" + i, ClaimTemplateTarget.ACCESS_TOKEN));
		}
		assertThatThrownBy(() -> ClaimTemplateValidator.validate(tooMany))
				.isInstanceOf(ClaimTemplateValidationException.class)
				.hasMessageContaining("25");
	}

	@Test
	void rejectsDuplicateOverlappingTargetAndAllowsDisjointTargets() {
		ClaimTemplateRule accessRule = new ClaimTemplateRule(
				"tier", ClaimTemplateSource.USER_PUBLIC_METADATA, "tier", null, ClaimTemplateTarget.ACCESS_TOKEN);
		ClaimTemplateRule idRule = new ClaimTemplateRule(
				"tier", ClaimTemplateSource.USER_PUBLIC_METADATA, "tier", null, ClaimTemplateTarget.ID_TOKEN);
		ClaimTemplateRule bothRule = new ClaimTemplateRule(
				"tier", ClaimTemplateSource.USER_PUBLIC_METADATA, "tier", null, ClaimTemplateTarget.BOTH);

		assertThat(ClaimTemplateValidator.validate(List.of(accessRule, idRule))).hasSize(2);
		assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(accessRule, bothRule)))
				.isInstanceOf(ClaimTemplateValidationException.class)
				.hasMessageContaining("Duplicate");
	}

	@Test
	void validatesMetadataPathSyntaxAndDepth() {
		for (String badPath : List.of("", " ", ".leading", "trailing.", "a..b", "bad$path", "a.b.c.d.e.f")) {
			ClaimTemplateRule rule = new ClaimTemplateRule(
					"custom", ClaimTemplateSource.USER_PUBLIC_METADATA, badPath, null, ClaimTemplateTarget.ACCESS_TOKEN);
			assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(rule)))
					.isInstanceOf(ClaimTemplateValidationException.class);
		}
	}

	@Test
	void validatesStaticValueTypes() {
		assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(
				new ClaimTemplateRule("x", ClaimTemplateSource.STATIC, null, null, ClaimTemplateTarget.ACCESS_TOKEN))))
				.isInstanceOf(ClaimTemplateValidationException.class);
		assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(
				new ClaimTemplateRule("x", ClaimTemplateSource.STATIC, null, "   ", ClaimTemplateTarget.ACCESS_TOKEN))))
				.isInstanceOf(ClaimTemplateValidationException.class);
		assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(
				new ClaimTemplateRule("x", ClaimTemplateSource.STATIC, null, 123, ClaimTemplateTarget.ACCESS_TOKEN))))
				.isInstanceOf(ClaimTemplateValidationException.class);
		assertThatThrownBy(() -> ClaimTemplateValidator.validate(List.of(
				new ClaimTemplateRule("x", ClaimTemplateSource.STATIC, null, Map.of("k", "v"), ClaimTemplateTarget.ACCESS_TOKEN))))
				.isInstanceOf(ClaimTemplateValidationException.class);
	}

}
