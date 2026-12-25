package com.yigitucun.warden.email.application;

import java.util.Map;
import java.util.Set;

import com.yigitucun.warden.email.domain.EmailTemplateKey;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailTemplateRendererTest {

	@Test
	void substitutesAllowlistedVariablesAndStripsUnknownPlaceholders() {
		String html = "<p>Hello {{ user.name }} ({{ unknown.var }} {{ user.password }}) from {{ realm.name }}</p>";
		String rendered = EmailTemplateRenderer.renderHtml(
				EmailTemplateKey.VERIFICATION_EMAIL,
				html,
				Map.of(
						"user.name", "Jane",
						"realm.name", "Acme Corp",
						"user.password", "should-never-appear",
						"unknown.var", "nope"
				)
		);

		assertThat(rendered).isEqualTo("<p>Hello Jane ( ) from Acme Corp</p>");
		assertThat(rendered).doesNotContain("should-never-appear");
		assertThat(rendered).doesNotContain("nope");
	}

	@Test
	void sstiPayloadsAreNeverEvaluated() {
		String template = "Math={{ 7*7 }} SpEL=${T(java.lang.Runtime).getRuntime().exec('id')} Expr=#{7*7}";
		String renderedHtml = EmailTemplateRenderer.renderHtml(
				EmailTemplateKey.WELCOME_EMAIL,
				template,
				Map.of("realm.name", "Acme")
		);
		String renderedText = EmailTemplateRenderer.renderText(
				EmailTemplateKey.WELCOME_EMAIL,
				template,
				Map.of("realm.name", "Acme")
		);

		assertThat(renderedHtml).doesNotContain("49");
		assertThat(renderedHtml).isEqualTo("Math= SpEL=${T(java.lang.Runtime).getRuntime().exec('id')} Expr=#{7*7}");
		assertThat(renderedText).isEqualTo("Math= SpEL=${T(java.lang.Runtime).getRuntime().exec('id')} Expr=#{7*7}");
	}

	@Test
	void singlePassSubstitutionDoesNotReExpandInjectedPlaceholdersOrRegexGroups() {
		String rendered = EmailTemplateRenderer.renderText(
				EmailTemplateKey.WELCOME_EMAIL,
				"Hi {{ user.name }} in {{ realm.name }}",
				Map.of(
						"user.name", "{{ realm.name }} $1 \\test",
						"realm.name", "SecretRealm"
				)
		);

		assertThat(rendered).isEqualTo("Hi {{ realm.name }} $1 \\test in SecretRealm");
	}

	@Test
	void escapesHtmlXssPayloadsInVariables() {
		String html = "<a href=\"{{ url }}\">{{ user.name }}</a>";
		String rendered = EmailTemplateRenderer.renderHtml(
				EmailTemplateKey.VERIFICATION_EMAIL,
				html,
				Map.of(
						"user.name", "<script>alert(1)</script>\" onload=\"x",
						"url", "https://id.example.com/verify?a=1&b=2"
				)
		);

		assertThat(rendered).doesNotContain("<script>");
		assertThat(rendered).contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot; onload=&quot;x");
		assertThat(rendered).contains("href=\"https://id.example.com/verify?a=1&amp;b=2\"");
	}

	@Test
	void stripsCrlfAndNullBytesFromHeaders() {
		String subject = EmailTemplateRenderer.renderHeader(
				EmailTemplateKey.PASSWORD_RESET,
				"Reset for {{ user.name }}\r\nBcc: evil@attacker.test\0",
				Map.of("user.name", "Alice\r\nX-Injected: true\0Bob")
		);

		assertThat(subject).doesNotContain("\r", "\n", "\0");
		assertThat(subject).isEqualTo("Reset for Alice X-Injected: trueBob Bcc: evil@attacker.test");

		assertThatThrownBy(() -> EmailTemplateRenderer.validateFromTemplate(
				EmailTemplateKey.PASSWORD_RESET,
				"Warden <noreply@example.com>\r\nBcc: evil@attacker.test"
		)).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> EmailTemplateRenderer.validateSubjectTemplate(
				"Reset\nBcc: evil@attacker.test"
		)).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void validatesFromAddressTemplateWithAllowlistedPlaceholder() {
		String validated = EmailTemplateRenderer.validateFromTemplate(
				EmailTemplateKey.VERIFICATION_EMAIL,
				"{{ realm.name }} <noreply@acme.example.com>"
		);
		assertThat(validated).isEqualTo("{{ realm.name }} <noreply@acme.example.com>");

		assertThatThrownBy(() -> EmailTemplateRenderer.validateFromTemplate(
				EmailTemplateKey.VERIFICATION_EMAIL,
				"not-an-email"
		)).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void rejectsUnsafeEmailUrlsAndExternalOpenRedirects() {
		assertThat(EmailTemplateRenderer.sanitizeUrlForEmail("javascript:alert(1)", false)).isEmpty();
		assertThat(EmailTemplateRenderer.sanitizeUrlForEmail("data:text/html,<script>alert(1)</script>", false)).isEmpty();
		assertThat(EmailTemplateRenderer.sanitizeUrlForEmail("http://evil.example.com/phish", false)).isEmpty();
		assertThat(EmailTemplateRenderer.sanitizeUrlForEmail("http://localhost:8080/realms/acme/verify", false))
				.isEqualTo("http://localhost:8080/realms/acme/verify");
		assertThat(EmailTemplateRenderer.sanitizeUrlForEmail("https://id.example.com/verify", false))
				.isEqualTo("https://id.example.com/verify");
		assertThat(EmailTemplateRenderer.sanitizeUrlForEmail("mailto:support@example.com", true))
				.isEqualTo("mailto:support@example.com");
		assertThat(EmailTemplateRenderer.sanitizeUrlForEmail("mailto:support@example.com", false)).isEmpty();

		Set<String> allowedOrigins = Set.of("https://app.acme.test", "http://localhost:8080");
		assertThat(EmailTemplateRenderer.validateRedirectUrl("/welcome", allowedOrigins)).isEqualTo("/welcome");
		assertThat(EmailTemplateRenderer.validateRedirectUrl("https://app.acme.test/after-verify", allowedOrigins))
				.isEqualTo("https://app.acme.test/after-verify");
		assertThat(EmailTemplateRenderer.validateRedirectUrl("http://localhost:8080/done", allowedOrigins))
				.isEqualTo("http://localhost:8080/done");

		assertThatThrownBy(() -> EmailTemplateRenderer.validateRedirectUrl("//evil.example.com", allowedOrigins))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EmailTemplateRenderer.validateRedirectUrl("javascript:alert(1)", allowedOrigins))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EmailTemplateRenderer.validateRedirectUrl("data:text/html,hi", allowedOrigins))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EmailTemplateRenderer.validateRedirectUrl("https://evil.example.com/phish", allowedOrigins))
				.isInstanceOf(IllegalArgumentException.class);
	}

}
