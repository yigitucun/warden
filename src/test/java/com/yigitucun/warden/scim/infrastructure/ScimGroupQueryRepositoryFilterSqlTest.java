package com.yigitucun.warden.scim.infrastructure;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.scim.application.ScimFilterParser;
import com.yigitucun.warden.scim.domain.ScimFilter;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ScimGroupQueryRepositoryFilterSqlTest {

	@Test
	void compilesQuotedSqlInjectionLiteralStrictlyAsBindParameterNeverInSqlText() {
		String payload = "Engineering' OR '1'='1'; DROP TABLE groups;--";
		ScimFilter filter = ScimFilterParser.parseGroupFilter("displayName eq \"" + payload + "\"");

		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		ScimGroupQueryRepository.compileFilter(filter, false, sql, params, new int[] { 0 });

		assertThat(sql.toString())
				.isEqualTo("(g.name IS NOT NULL AND LOWER(g.name) = :p0)")
				.doesNotContain("DROP TABLE")
				.doesNotContain("Engineering");
		assertThat(params).containsEntry("p0", payload.toLowerCase());
	}

	@Test
	void compilesMembersValueFilterWithOrganizationMemberJoinWhenOrgScoped() {
		UUID userId = UUID.fromString("22222222-2222-2222-2222-222222222222");
		ScimFilter filter = ScimFilterParser.parseGroupFilter("members.value eq \"" + userId + "\"");

		StringBuilder realmSql = new StringBuilder();
		Map<String, Object> realmParams = new LinkedHashMap<>();
		ScimGroupQueryRepository.compileFilter(filter, false, realmSql, realmParams, new int[] { 0 });
		assertThat(realmSql.toString())
				.contains("FROM user_groups ug")
				.doesNotContain("organization_members")
				.contains("ug.user_id = :p0");
		assertThat(realmParams).containsEntry("p0", userId);

		StringBuilder orgSql = new StringBuilder();
		Map<String, Object> orgParams = new LinkedHashMap<>();
		ScimGroupQueryRepository.compileFilter(filter, true, orgSql, orgParams, new int[] { 0 });
		assertThat(orgSql.toString())
				.contains("INNER JOIN organization_members om")
				.contains("om.organization_id = :organizationId")
				.contains("ug.user_id = :p0");
		assertThat(orgParams).containsEntry("p0", userId);
	}

	@Test
	void compilesNonUuidMemberValueAndIdEqualityToSafeFalse() {
		ScimFilter badMember = ScimFilterParser.parseGroupFilter("members.value eq \"not-a-uuid\"");
		StringBuilder memberSql = new StringBuilder();
		Map<String, Object> memberParams = new LinkedHashMap<>();
		ScimGroupQueryRepository.compileFilter(badMember, false, memberSql, memberParams, new int[] { 0 });
		assertThat(memberSql.toString()).isEqualTo("FALSE");
		assertThat(memberParams).isEmpty();

		ScimFilter badId = ScimFilterParser.parseGroupFilter("id eq \"not-a-uuid\"");
		StringBuilder idSql = new StringBuilder();
		Map<String, Object> idParams = new LinkedHashMap<>();
		ScimGroupQueryRepository.compileFilter(badId, false, idSql, idParams, new int[] { 0 });
		assertThat(idSql.toString()).isEqualTo("FALSE");
		assertThat(idParams).isEmpty();
	}

	@Test
	void escapesLikeWildcardsInGroupContainsAndStartsWithFilters() {
		ScimFilter filter = ScimFilterParser.parseGroupFilter("displayName co \"100%_eng\\\\team\"");

		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		ScimGroupQueryRepository.compileFilter(filter, false, sql, params, new int[] { 0 });

		assertThat(sql.toString()).contains("LIKE :p0 ESCAPE '\\'");
		assertThat(params).containsEntry("p0", "%100\\%\\_eng\\\\team%");
	}

}
