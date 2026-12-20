package com.yigitucun.warden.email.application;

import java.util.Locale;

import com.yigitucun.warden.web.WardenLocalizer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.context.support.ResourceBundleMessageSource;

import static org.assertj.core.api.Assertions.assertThat;

class TransactionalEmailTemplateServiceTest {

	private TransactionalEmailTemplateService templateService;

	@BeforeEach
	void setUp() {
		ResourceBundleMessageSource messageSource = new ResourceBundleMessageSource();
		messageSource.setBasename("messages");
		messageSource.setDefaultEncoding("UTF-8");
		messageSource.setFallbackToSystemLocale(false);
		this.templateService = new TransactionalEmailTemplateService(new WardenLocalizer(messageSource));
		LocaleContextHolder.setLocale(Locale.ENGLISH);
	}

	@AfterEach
	void tearDown() {
		LocaleContextHolder.resetLocaleContext();
	}

	@Test
	void rendersVerificationEmailWithInlineStylesButtonAndPlainTextFallback() {
		String verifyUrl = "https://auth.example.com/realms/acme/verify-email?token=abc123";
		RenderedEmail email = templateService.renderEmailVerification("Acme Corp", "alice", verifyUrl);

		assertThat(email.subject()).isEqualTo("Verify your email - Acme Corp");
		assertThat(email.plainTextBody())
				.contains("Warden — Acme Corp")
				.contains("Hi alice,")
				.contains(verifyUrl)
				.contains("24 hours");

		assertThat(email.htmlBody())
				.contains("background-color:#f4f4f5")
				.contains("max-width:520px")
				.contains("background-color:#ffffff")
				.contains("border:1px solid #e4e4e7")
				.contains("border-radius:12px")
				.contains("background-color:#18181b;color:#ffffff")
				.contains("Verify email address")
				.contains(verifyUrl)
				.doesNotContain("<link ")
				.doesNotContain("@import");
	}

	@Test
	void rendersPasswordResetAndTestEmailInTurkishWhenLocaleIsTr() {
		LocaleContextHolder.setLocale(Locale.forLanguageTag("tr"));

		RenderedEmail reset = templateService.renderPasswordReset(
				"Acme Corp",
				"ali",
				"https://auth.example.com/realms/acme/reset-password?token=xyz"
		);
		assertThat(reset.subject()).contains("Şifre sıfırlama talimatları");
		assertThat(reset.htmlBody())
				.contains("Şifrenizi sıfırlayın")
				.contains("Merhaba ali,")
				.contains("Şifreyi sıfırla")
				.contains("30 dakika");
		assertThat(reset.plainTextBody()).contains("Merhaba ali,").contains("token=xyz");

		RenderedEmail test = templateService.renderTestEmail("acme", "Acme Corp");
		assertThat(test.subject()).contains("acme");
		assertThat(test.htmlBody())
				.contains("SMTP yapılandırması doğrulandı")
				.contains("Acme Corp")
				.doesNotContain("background-color:#18181b;color:#ffffff");
	}

	@Test
	void escapesDynamicValuesAgainstXssInHtmlBody() {
		RenderedEmail email = templateService.renderEmailVerification(
				"<script>alert(1)</script>",
				"\"bad\"<user>",
				"https://auth.example.com/verify?token=a&b=<x>"
		);

		assertThat(email.htmlBody())
				.doesNotContain("<script>alert(1)</script>")
				.contains("&lt;script&gt;alert(1)&lt;/script&gt;")
				.contains("&quot;bad&quot;&lt;user&gt;")
				.contains("token=a&amp;b=&lt;x&gt;");
	}

}
