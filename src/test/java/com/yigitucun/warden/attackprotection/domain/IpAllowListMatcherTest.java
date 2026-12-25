package com.yigitucun.warden.attackprotection.domain;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class IpAllowListMatcherTest {

	@Test
	void emptyAllowListNeverMatches() {
		assertThat(IpAllowListMatcher.EMPTY.isEmpty()).isTrue();
		assertThat(IpAllowListMatcher.EMPTY.matches("127.0.0.1")).isFalse();
		assertThat(IpAllowListMatcher.parse("   \n ,  ").isEmpty()).isTrue();
	}

	@Test
	void matchesExactIpv4AndIpv6Literals() {
		IpAllowListMatcher matcher = IpAllowListMatcher.parse("127.0.0.1, 2001:0db8:0000:0000:0000:0000:0000:0001");

		assertThat(matcher.matches("127.0.0.1")).isTrue();
		assertThat(matcher.matches("127.0.0.2")).isFalse();
		assertThat(matcher.matches("2001:db8::1")).isTrue();
		assertThat(matcher.matches("2001:db8::2")).isFalse();
		assertThat(matcher.matches(null)).isFalse();
		assertThat(matcher.matches("not-an-ip")).isFalse();
	}

	@Test
	void matchesIpv4CidrRangesIncludingBoundaries() {
		IpAllowListMatcher matcher = IpAllowListMatcher.parse("10.0.0.0/8\n192.168.10.128/25\n203.0.113.5/32");

		assertThat(matcher.matches("10.255.255.255")).isTrue();
		assertThat(matcher.matches("11.0.0.1")).isFalse();
		assertThat(matcher.matches("192.168.10.128")).isTrue();
		assertThat(matcher.matches("192.168.10.255")).isTrue();
		assertThat(matcher.matches("192.168.10.127")).isFalse();
		assertThat(matcher.matches("203.0.113.5")).isTrue();
		assertThat(matcher.matches("203.0.113.6")).isFalse();

		IpAllowListMatcher allIpv4 = IpAllowListMatcher.parse("0.0.0.0/0");
		assertThat(allIpv4.matches("8.8.8.8")).isTrue();
		assertThat(allIpv4.matches("2001:db8::1")).isFalse();
	}

	@Test
	void matchesIpv6CidrAndIpv4MappedLiterals() {
		IpAllowListMatcher matcher = IpAllowListMatcher.parse("2001:db8::/32, ::ffff:198.51.100.0/120");

		assertThat(matcher.matches("2001:db8:abcd::42")).isTrue();
		assertThat(matcher.matches("2001:db9::1")).isFalse();
		assertThat(matcher.matches("198.51.100.77")).isTrue();
		assertThat(matcher.matches("::ffff:198.51.100.77")).isTrue();
		assertThat(matcher.matches("198.51.101.1")).isFalse();
	}

	@Test
	void parsesCommaNewlineAndWhitespaceMixedEntriesAndNormalizes() {
		IpAllowListMatcher.ValidationResult result = IpAllowListMatcher.validate(
				"  127.0.0.1 , 10.0.0.0/8 \r\n\n  2001:db8::/32  , "
		);

		assertThat(result.valid()).isTrue();
		assertThat(result.tooLong()).isFalse();
		assertThat(result.invalidEntries()).isEmpty();
		assertThat(result.normalized()).isEqualTo("127.0.0.1\n10.0.0.0/8\n2001:db8::/32");
	}

	@Test
	void rejectsHostnamesShorthandAndOutOfRangePrefixes() {
		String invalid = "example.com, 10.1, 192.168.1.0/33, 2001:db8::/129, 10.0.0.0/-1, 10.0.0.1/abc, ::ffff:10.0.0.0/64, 10.0.0.1/8/16, [::1], fe80::1%eth0";
		IpAllowListMatcher.ValidationResult result = IpAllowListMatcher.validate(invalid);

		assertThat(result.valid()).isFalse();
		assertThat(result.invalidEntries()).containsExactly(
				"example.com",
				"10.1",
				"192.168.1.0/33",
				"2001:db8::/129",
				"10.0.0.0/-1",
				"10.0.0.1/abc",
				"::ffff:10.0.0.0/64",
				"10.0.0.1/8/16",
				"[::1]",
				"fe80::1%eth0"
		);
		assertThatThrownBy(() -> IpAllowListMatcher.parse("example.com"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("example.com");
	}

	@Test
	void rejectsOversizedAllowlist() {
		String oversized = "10.0.0.1\n".repeat(1_000);
		IpAllowListMatcher.ValidationResult result = IpAllowListMatcher.validate(oversized);

		assertThat(result.valid()).isFalse();
		assertThat(result.tooLong()).isTrue();
	}

	@Test
	void parsesAndCanonicalizesSingleIpLiteralsStrictly() {
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("203.0.113.42")).isEqualTo("203.0.113.42");
		assertThat(IpAllowListMatcher.parseSingleIpLiteral(" 10.0.0.1 ")).isEqualTo("10.0.0.1");
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("0.0.0.0")).isEqualTo("0.0.0.0");
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("2001:0db8:0000:0000:0000:0000:0000:0001"))
				.isEqualTo("2001:db8::1");
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("0:0:0:0:0:0:0:1")).isEqualTo("::1");
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("2001:DB8::1")).isEqualTo("2001:db8::1");

		assertThat(IpAllowListMatcher.parseSingleIpLiteral(null)).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("   ")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("10.0.0.0/8")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("2001:db8::/32")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("example.com")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("localhost")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("[::1]")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("fe80::1%eth0")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("192.168.01.1")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("999.0.0.1")).isNull();
		assertThat(IpAllowListMatcher.parseSingleIpLiteral("10.0.0.1 10.0.0.2")).isNull();
	}

}
