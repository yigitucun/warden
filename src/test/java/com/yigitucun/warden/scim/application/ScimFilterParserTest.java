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

class ScimFilterParserTest {

	@Test
	void returnsNullForNullOrBlankFilter() {
		assertThat(ScimFilterParser.parse(null)).isNull();
		assertThat(ScimFilterParser.parse("")).isNull();
		assertThat(ScimFilterParser.parse("   ")).isNull();
	}

	@Test
	void parsesBasicComparisonAndPresenceOperators() {
		ScimFilter eq = ScimFilterParser.parse("userName eq \"alice@acme.com\"");
		assertThat(eq).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.USER_NAME, ScimFilterOperator.EQ, "alice@acme.com", null));

		ScimFilter co = ScimFilterParser.parse("name.givenName co \"Ali\"");
		assertThat(co).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.GIVEN_NAME, ScimFilterOperator.CO, "Ali", null));

		ScimFilter sw = ScimFilterParser.parse("name.familyName sw \"Smi\"");
		assertThat(sw).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.FAMILY_NAME, ScimFilterOperator.SW, "Smi", null));

		ScimFilter pr = ScimFilterParser.parse("externalId pr");
		assertThat(pr).isEqualTo(new ScimFilter.Presence(ScimFilterAttribute.EXTERNAL_ID));

		ScimFilter display = ScimFilterParser.parse("displayName eq \"Alice Smith\"");
		assertThat(display).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.DISPLAY_NAME, ScimFilterOperator.EQ, "Alice Smith", null));

		ScimFilter id = ScimFilterParser.parse("id eq \"11111111-1111-1111-1111-111111111111\"");
		assertThat(id).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.ID, ScimFilterOperator.EQ, "11111111-1111-1111-1111-111111111111", null));
	}

	@Test
	void parsesEmailsDotValueAndValuePathExpressions() {
		ScimFilter dotEmail = ScimFilterParser.parse("emails.value eq \"alice@acme.com\"");
		assertThat(dotEmail).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.EMAIL_VALUE, ScimFilterOperator.EQ, "alice@acme.com", null));

		ScimFilter workEmail = ScimFilterParser.parse("emails[type eq \"work\"].value eq \"alice@acme.com\"");
		assertThat(workEmail).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.EMAIL_VALUE, ScimFilterOperator.EQ, "alice@acme.com", null));

		ScimFilter primaryWorkEmail = ScimFilterParser.parse(
				"emails[type eq \"work\" and primary eq true].value sw \"alice\"");
		assertThat(primaryWorkEmail).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.EMAIL_VALUE, ScimFilterOperator.SW, "alice", null));

		ScimFilter workEmailPr = ScimFilterParser.parse("emails[type eq \"work\"].value pr");
		assertThat(workEmailPr).isEqualTo(new ScimFilter.Presence(ScimFilterAttribute.EMAIL_VALUE));

		ScimFilter homeEmail = ScimFilterParser.parse("emails[type eq \"home\"].value eq \"alice@home.test\"");
		assertThat(homeEmail).isEqualTo(new ScimFilter.Constant(false));
	}

	@Test
	void parsesBooleanActiveAndLogicalCombinatorsWithPrecedence() {
		ScimFilter filter = ScimFilterParser.parse(
				"(userName sw \"al\" OR emails.value co \"acme\") AND active eq true");

		assertThat(filter).isInstanceOf(ScimFilter.Logical.class);
		ScimFilter.Logical andNode = (ScimFilter.Logical) filter;
		assertThat(andNode.operator()).isEqualTo(ScimFilter.LogicalOperator.AND);
		assertThat(andNode.left()).isInstanceOf(ScimFilter.Logical.class);
		assertThat(((ScimFilter.Logical) andNode.left()).operator()).isEqualTo(ScimFilter.LogicalOperator.OR);
		assertThat(andNode.right()).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.ACTIVE, ScimFilterOperator.EQ, null, true));

		// Entra-style string boolean in filter
		ScimFilter stringBool = ScimFilterParser.parse("active eq \"False\"");
		assertThat(stringBool).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.ACTIVE, ScimFilterOperator.EQ, null, false));
	}

	@Test
	void supportsCoreSchemaUrnPrefixAndNotOperatorAndEscapes() {
		ScimFilter urnPrefixed = ScimFilterParser.parse(
				"urn:ietf:params:scim:schemas:core:2.0:User:userName eq \"a\\\"b\\\\c\"");
		assertThat(urnPrefixed).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.USER_NAME, ScimFilterOperator.EQ, "a\"b\\c", null));

		ScimFilter negated = ScimFilterParser.parse("not (active eq false)");
		assertThat(negated).isEqualTo(new ScimFilter.Not(new ScimFilter.Comparison(
				ScimFilterAttribute.ACTIVE, ScimFilterOperator.EQ, null, false)));
	}

	@Test
	void treatsQuotedSqlInjectionPayloadAsLiteralStringNeverAsSqlSyntax() {
		String payload = "alice' OR '1'='1'; DROP TABLE users;--";
		ScimFilter parsed = ScimFilterParser.parse("userName eq \"" + payload + "\"");
		assertThat(parsed).isEqualTo(new ScimFilter.Comparison(
				ScimFilterAttribute.USER_NAME, ScimFilterOperator.EQ, payload, null));
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"userName eq \"a\" OR 1=1; DROP TABLE users;--",
			"userName eq \"a\"; SELECT * FROM scim_tokens",
			"password eq \"secret\"",
			"unknownAttr eq \"foo\"",
			"userName gt \"a\"",
			"userName ew \"a\"",
			"userName = \"a\"",
			"userName eq",
			"userName eq true",
			"active co \"true\"",
			"active eq \"maybe\"",
			"(userName eq \"a\"",
			"userName eq \"unterminated",
			"emails[type eq \"work\".value eq \"a@b.com\"",
			"emails[unknown eq \"work\"].value eq \"a@b.com\"",
			"name[type eq \"work\"].givenName eq \"Ali\"",
			"and userName eq \"a\"",
			"userName eq \"a\" or",
			"not userName eq \"a\"",
			"userName eq \"a\" extra"
	})
	void rejectsMalformedUnsupportedAndStructuralSqlInjectionFilters(String badFilter) {
		assertThatThrownBy(() -> ScimFilterParser.parse(badFilter))
				.isInstanceOf(ScimException.class)
				.satisfies(ex -> {
					ScimException scimEx = (ScimException) ex;
					assertThat(scimEx.httpStatus()).isEqualTo(400);
					assertThat(scimEx.scimType()).isEqualTo(ScimErrorType.INVALID_FILTER);
				});
	}

	@Test
	void rejectsExcessiveFilterLengthAndNestingDepth() {
		String tooLong = "userName eq \"" + "a".repeat(2100) + "\"";
		assertThatThrownBy(() -> ScimFilterParser.parse(tooLong))
				.isInstanceOf(ScimException.class)
				.extracting(ex -> ((ScimException) ex).scimType())
				.isEqualTo(ScimErrorType.INVALID_FILTER);

		String tooDeep = "(".repeat(20) + "active eq true" + ")".repeat(20);
		assertThatThrownBy(() -> ScimFilterParser.parse(tooDeep))
				.isInstanceOf(ScimException.class)
				.extracting(ex -> ((ScimException) ex).scimType())
				.isEqualTo(ScimErrorType.INVALID_FILTER);
	}

}
