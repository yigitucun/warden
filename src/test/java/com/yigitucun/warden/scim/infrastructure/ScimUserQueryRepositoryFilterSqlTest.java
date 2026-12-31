package com.yigitucun.warden.scim.infrastructure;

import java.util.LinkedHashMap;
import java.util.Map;

import com.yigitucun.warden.scim.application.ScimFilterParser;
import com.yigitucun.warden.scim.domain.ScimFilter;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ScimUserQueryRepositoryFilterSqlTest {

	@Test
	void compilesQuotedSqlInjectionLiteralStrictlyAsBindParameterNeverInSqlText() {
		String payload = "alice' OR '1'='1'; DROP TABLE users;--";
		ScimFilter filter = ScimFilterParser.parse("userName eq \"" + payload + "\"");

		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		ScimUserQueryRepository.compileFilter(filter, sql, params, new int[] { 0 });

		assertThat(sql.toString())
				.isEqualTo("(u.username IS NOT NULL AND LOWER(u.username) = :p0)")
				.doesNotContain("DROP TABLE")
				.doesNotContain("alice");
		assertThat(params).containsEntry("p0", payload.toLowerCase());
	}

	@Test
	void escapesLikeWildcardsInContainsAndStartsWithFilters() {
		ScimFilter filter = ScimFilterParser.parse("emails[type eq \"work\"].value co \"100%_test\\\\x\"");

		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		ScimUserQueryRepository.compileFilter(filter, sql, params, new int[] { 0 });

		assertThat(sql.toString())
				.contains("LIKE :p0 ESCAPE '\\'")
				.doesNotContain("100%");
		assertThat(params).containsEntry("p0", "%100\\%\\_test\\\\x%");
	}

	@Test
	void compilesNonUuidIdEqualityToSafeFalseWithoutTypeCastError() {
		ScimFilter filter = ScimFilterParser.parse("id eq \"not-a-valid-uuid\"");

		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		ScimUserQueryRepository.compileFilter(filter, sql, params, new int[] { 0 });

		assertThat(sql.toString()).isEqualTo("FALSE");
		assertThat(params).isEmpty();
	}

}
