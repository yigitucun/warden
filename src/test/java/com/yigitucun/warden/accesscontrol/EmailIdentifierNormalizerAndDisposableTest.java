package com.yigitucun.warden.accesscontrol;

import com.yigitucun.warden.accesscontrol.application.DisposableEmailChecker;
import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailIdentifierNormalizerAndDisposableTest {

	@Test
	void normalizesEmailsWithCaseWhitespaceAndTrailingDots() {
		assertThat(EmailIdentifierNormalizer.normalizeEmail("  Alice+Tag@SUB.Example.COM.  "))
				.isEqualTo("alice+tag@sub.example.com");
		assertThat(EmailIdentifierNormalizer.normalizeEmail("bob@acme.io..."))
				.isEqualTo("bob@acme.io");
		assertThatThrownBy(() -> EmailIdentifierNormalizer.normalizeEmail("not-an-email"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EmailIdentifierNormalizer.normalizeEmail("alice@localhost"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EmailIdentifierNormalizer.normalizeEmail("a..b@example.com"))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void normalizesAndMatchesDomainsAndSubdomains() {
		assertThat(EmailIdentifierNormalizer.normalizeDomain("  @SUB.Example.COM. "))
				.isEqualTo("sub.example.com");
		assertThat(EmailIdentifierNormalizer.domainMatches("example.com", "example.com")).isTrue();
		assertThat(EmailIdentifierNormalizer.domainMatches("sub.example.com", "example.com")).isTrue();
		assertThat(EmailIdentifierNormalizer.domainMatches("a.b.example.com.", "EXAMPLE.COM.")).isTrue();
		assertThat(EmailIdentifierNormalizer.domainMatches("notexample.com", "example.com")).isFalse();
		assertThat(EmailIdentifierNormalizer.domainMatches("example.com", "sub.example.com")).isFalse();

		assertThatThrownBy(() -> EmailIdentifierNormalizer.normalizeDomain("*.example.com"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EmailIdentifierNormalizer.normalizeDomain("bad domain"))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void detectsEmailSubaddressesOnlyInLocalPart() {
		assertThat(EmailIdentifierNormalizer.hasSubaddress("alice+news@example.com")).isTrue();
		assertThat(EmailIdentifierNormalizer.hasSubaddress("alice@example.com")).isFalse();
		assertThat(EmailIdentifierNormalizer.hasSubaddress("alice+tag+2@example.com")).isTrue();
		assertThat(EmailIdentifierNormalizer.hasSubaddress("plain@sub.example.com")).isFalse();
	}

	@Test
	void bundledDisposableEmailCheckerLoadsAndMatchesExactAndSubdomains() {
		DisposableEmailChecker checker = new DisposableEmailChecker();
		assertThat(checker.domainCount()).isGreaterThan(100);
		assertThat(checker.isDisposable("spammer@mailinator.com")).isTrue();
		assertThat(checker.isDisposable("USER@SUB.Mailinator.COM.")).isTrue();
		assertThat(checker.isDisposable("throwaway@temp-mail.org")).isTrue();
		assertThat(checker.isDisposable("yopmail.com")).isTrue();
		assertThat(checker.isDisposable("alice@acme.test")).isFalse();
		assertThat(checker.isDisposable("alice@notmailinator.com")).isFalse();
		assertThat(checker.isDisposable("alice@example.com")).isFalse();
	}

}
