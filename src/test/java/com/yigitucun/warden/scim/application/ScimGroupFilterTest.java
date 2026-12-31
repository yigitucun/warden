package com.yigitucun.warden.scim.application;

import com.yigitucun.warden.scim.domain.ScimErrorType;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimFilter;
import com.yigitucun.warden.scim.domain.ScimFilterAttribute;
import com.yigitucun.warden.scim.domain.ScimFilterOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ScimGroupFilterTest {

	@Test
	void returnsNullForNullOrBlankGroupFilter() {
		assertThat(ScimFilterParser.parseGroupFilter(null)).isNull();
		assertThat(ScimFilterParser.parseGroupFilter("")).isNull();
		assertThat(ScimFilterParser.parseGroupFilter("   ")).isNull();
	}

	@Test
	void parsesAllAllowedGroupAttributesAndOperators() {
		ScimFilter displayEq = ScimFilterParser.parseGroupFilter("displayName eq \"Engineering\"");
		assertThat(displayEq).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.DISPLAY_NAME, ScimFilterOperator.EQ, "Engineering", null));

		ScimFilter displayCo = ScimFilterParser.parseGroupFilter("displayName co \"Eng\"");
		assertThat(displayCo).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.DISPLAY_NAME, ScimFilterOperator.CO, "Eng", null));

		ScimFilter extSw = ScimFilterParser.parseGroupFilter("externalId sw \"okta-\"");
		assertThat(extSw).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.EXTERNAL_ID, ScimFilterOperator.SW, "okta-", null));

		ScimFilter extPr = ScimFilterParser.parseGroupFilter("externalId pr");
		assertThat(extPr).isEqualTo(new ScimFilter.Presence(ScimFilterAttribute.EXTERNAL_ID));

		ScimFilter idEq = ScimFilterParser.parseGroupFilter("id eq \"11111111-1111-1111-1111-111111111111\"");
		assertThat(idEq).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.ID, ScimFilterOperator.EQ, "11111111-1111-1111-1111-111111111111", null));

		ScimFilter memberEq = ScimFilterParser.parseGroupFilter(
				"members.value eq \"22222222-2222-2222-2222-222222222222\"");
		assertThat(memberEq).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.MEMBER_VALUE,
				ScimFilterOperator.EQ,
				"22222222-2222-2222-2222-222222222222",
				null
		));

		ScimFilter membersPr = ScimFilterParser.parseGroupFilter("members pr");
		assertThat(membersPr).isEqualTo(new ScimFilter.Presence(ScimFilterAttribute.MEMBER_VALUE));
	}

	@Test
	void parsesMembersValuePathLogicalCombinatorsAndCoreGroupUrnPrefix() {
		ScimFilter valuePath = ScimFilterParser.parseGroupFilter(
				"members[value eq \"22222222-2222-2222-2222-222222222222\"]");
		assertThat(valuePath).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.MEMBER_VALUE,
				ScimFilterOperator.EQ,
				"22222222-2222-2222-2222-222222222222",
				null
		));

		ScimFilter typedValuePath = ScimFilterParser.parseGroupFilter(
				"members[type eq \"User\"].value eq \"22222222-2222-2222-2222-222222222222\"");
		assertThat(typedValuePath).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.MEMBER_VALUE,
				ScimFilterOperator.EQ,
				"22222222-2222-2222-2222-222222222222",
				null
		));

		ScimFilter nestedGroupType = ScimFilterParser.parseGroupFilter(
				"members[type eq \"Group\"].value eq \"22222222-2222-2222-2222-222222222222\"");
		assertThat(nestedGroupType).isEqualTo(new ScimFilter.Constant(false));

		ScimFilter compound = ScimFilterParser.parseGroupFilter(
				"(urn:ietf:params:scim:schemas:core:2.0:Group:displayName sw \"Eng\" OR externalId pr) "
						+ "AND not (displayName eq \"Legacy\")");
		assertThat(compound).isInstanceOf(ScimFilter.Logical.class);
		ScimFilter.Logical andNode = (ScimFilter.Logical) compound;
		assertThat(andNode.operator()).isEqualTo(ScimFilter.LogicalOperator.AND);
		assertThat(andNode.right()).isInstanceOf(ScimFilter.Not.class);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"userName eq \"alice\"",
			"active eq true",
			"emails.value eq \"a@b.test\"",
			"emails[type eq \"work\"].value eq \"a@b.test\"",
			"name.givenName eq \"Alice\"",
			"members.display eq \"Alice\"",
			"members[unknown eq \"x\"].value eq \"y\"",
			"displayName[value eq \"x\"]",
			"displayName eq \"a\" OR 1=1; DROP TABLE groups;--",
			"displayName gt \"a\"",
			"displayName eq",
			"urn:ietf:params:scim:schemas:core:2.0:User:displayName eq \"Eng\""
	})
	void rejectsUnsupportedUserOnlyMalformedAndInjectionGroupFilters(String badFilter) {
		assertThatThrownBy(() -> ScimFilterParser.parseGroupFilter(badFilter))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_FILTER);
				});
	}

	@Test
	void userFilterStillRejectsGroupOnlyMembersAttribute() {
		assertThatThrownBy(() -> ScimFilterParser.parse("members.value eq \"11111111-1111-1111-1111-111111111111\""))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_FILTER);
				});
	}

}
