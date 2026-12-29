package com.yigitucun.warden.permission.application;

import java.util.List;
import java.util.Locale;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PermissionServiceTest {

	@Test
	void normalizesValidPermissionNamesUsingLocaleRoot() {
		assertThat(PermissionService.normalizeName("billing:write")).isEqualTo("billing:write");
		assertThat(PermissionService.normalizeName("  invoices:read  ")).isEqualTo("invoices:read");
		assertThat(PermissionService.normalizeName("projects.manage")).isEqualTo("projects.manage");
		assertThat(PermissionService.normalizeName("0_reports-v2:export")).isEqualTo("0_reports-v2:export");
		assertThat(PermissionService.normalizeName("INVOICES:READ")).isEqualTo("invoices:read");
	}

	@Test
	void normalizationIsSafeUnderTurkishDefaultLocale() {
		Locale original = Locale.getDefault();
		try {
			Locale.setDefault(Locale.forLanguageTag("tr-TR"));
			assertThat(PermissionService.normalizeName("INVOICES:LIST")).isEqualTo("invoices:list");
			assertThat(PermissionService.normalizeName("BILLING:WRITE")).isEqualTo("billing:write");
			// Turkish dotted capital İ lowercases to i + combining dot above under Locale.ROOT and must be rejected.
			assertThatThrownBy(() -> PermissionService.normalizeName("\u0130NVOICES:READ"))
					.isInstanceOf(IllegalArgumentException.class);
		}
		finally {
			Locale.setDefault(original);
		}
	}

	@Test
	void rejectsInvalidPermissionNames() {
		for (String invalid : List.of(
				"",
				"   ",
				"billing write",
				":leading",
				".leading",
				"-leading",
				"_leading",
				"billing/write",
				"billing$write",
				"a".repeat(PermissionService.MAX_NAME_LENGTH + 1)
		)) {
			assertThatThrownBy(() -> PermissionService.normalizeName(invalid))
					.as("Expected rejection for: %s", invalid)
					.isInstanceOf(IllegalArgumentException.class);
		}
	}

	@Test
	void normalizesAndValidatesDescription() {
		assertThat(PermissionService.normalizeDescription(null)).isNull();
		assertThat(PermissionService.normalizeDescription("   ")).isNull();
		assertThat(PermissionService.normalizeDescription("  Manage billing  ")).isEqualTo("Manage billing");
		assertThatThrownBy(() -> PermissionService.normalizeDescription("x".repeat(PermissionService.MAX_DESCRIPTION_LENGTH + 1)))
				.isInstanceOf(IllegalArgumentException.class);
	}

}
