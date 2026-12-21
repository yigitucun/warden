package com.yigitucun.warden.branding.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.branding.infrastructure.RealmBrandingRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RealmBrandingServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-01-15T10:00:00Z");

	private RealmBrandingRepository repository;
	private RealmService realmService;
	private RealmBrandingService service;
	private UUID realmId;

	@BeforeEach
	void setUp() {
		this.repository = mock(RealmBrandingRepository.class);
		this.realmService = mock(RealmService.class);
		this.service = new RealmBrandingService(
				this.repository,
				this.realmService,
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);
		this.realmId = UUID.randomUUID();
		Realm realm = new Realm(this.realmId, "acme", "Acme Corp", true, FIXED_NOW, FIXED_NOW);
		when(this.realmService.getById(this.realmId)).thenReturn(realm);
		when(this.repository.save(any(RealmBranding.class))).thenAnswer(inv -> inv.getArgument(0));
	}

	@Test
	void returnsSafeDefaultsWhenNoRowExists() {
		when(this.repository.findByRealmId(this.realmId)).thenReturn(Optional.empty());

		RealmBranding branding = this.service.getOrDefaults(this.realmId);
		assertThat(branding.realmId()).isEqualTo(this.realmId);
		assertThat(branding.isCustomized()).isFalse();
		assertThat(branding.hasCssOverrides()).isFalse();
		assertThat(branding.updatedAt()).isNull();
		assertThat(this.service.findByRealmId(this.realmId)).isEmpty();
		assertThat(this.service.renderCss(branding)).isEmpty();
	}

	@Test
	void savesNormalizedValidBrandingAndRendersCss() {
		RealmBrandingUpdate update = new RealmBrandingUpdate(
				"  Acme Identity  ",
				"https://cdn.acme.test/logo.svg",
				"/images/acme-dark.svg",
				"https://cdn.acme.test/favicon.ico",
				"#2563EB",
				"#FACC15",
				"#F8FAFC",
				"#09090B",
				"#FFFFFF",
				"#18181B",
				"LG",
				"mailto:support@acme.test",
				"https://acme.test/privacy",
				"https://acme.test/terms",
				"  © Acme Corp  "
		);

		RealmBranding saved = this.service.save(this.realmId, update);
		assertThat(saved.displayName()).isEqualTo("Acme Identity");
		assertThat(saved.logoUrl()).isEqualTo("https://cdn.acme.test/logo.svg");
		assertThat(saved.logoDarkUrl()).isEqualTo("/images/acme-dark.svg");
		assertThat(saved.primaryColorLight()).isEqualTo("#2563eb");
		assertThat(saved.primaryColorDark()).isEqualTo("#facc15");
		assertThat(saved.borderRadius()).isEqualTo("lg");
		assertThat(saved.footerText()).isEqualTo("© Acme Corp");
		assertThat(saved.updatedAt()).isEqualTo(FIXED_NOW);

		String css = this.service.renderCss(saved);
		assertThat(css).isEqualTo("""
				:root {
				  --radius: 0.75rem;
				}

				:root:not(.dark) {
				  --primary: #2563eb;
				  --primary-foreground: #ffffff;
				  --background: #f8fafc;
				  --card: #ffffff;
				}

				.dark {
				  --primary: #facc15;
				  --primary-foreground: #0a0a0a;
				  --background: #09090b;
				  --card: #18181b;
				}
				""");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"javascript:alert(1)",
			"JAVASCRIPT:alert(1)",
			"data:image/svg+xml,<svg/>",
			"data:text/html,<h1>x</h1>",
			"//evil.test/logo.png",
			"/\\evil.test/logo.png",
			"http://insecure.test/logo.png",
			"https://cdn.test/logo.png\nbackground:red",
			"https://cdn.test/logo.png\r\nX-Inject:1",
			"/images/logo.png\u0000.svg",
			"https://user:pass@cdn.test/logo.png",
			"https://cdn.test/a.png); background: url(evil"
	})
	void rejectsUnsafeAssetUrls(String invalidUrl) {
		RealmBrandingUpdate logoUpdate = new RealmBrandingUpdate(
				null, invalidUrl, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null
		);
		assertThatThrownBy(() -> this.service.save(this.realmId, logoUpdate))
				.isInstanceOf(IllegalArgumentException.class);

		RealmBrandingUpdate faviconUpdate = new RealmBrandingUpdate(
				null, null, null, invalidUrl,
				null, null, null, null, null, null, null,
				null, null, null, null
		);
		assertThatThrownBy(() -> this.service.save(this.realmId, faviconUpdate))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"/privacy",
			"//evil.test/privacy",
			"http://acme.test/privacy",
			"mailto:privacy@acme.test",
			"javascript:alert(1)",
			"data:text/plain,hello"
	})
	void rejectsNonHttpsPrivacyAndTermsUrls(String invalidUrl) {
		RealmBrandingUpdate privacyUpdate = new RealmBrandingUpdate(
				null, null, null, null,
				null, null, null, null, null, null, null,
				null, invalidUrl, null, null
		);
		assertThatThrownBy(() -> this.service.save(this.realmId, privacyUpdate))
				.isInstanceOf(IllegalArgumentException.class);

		RealmBrandingUpdate termsUpdate = new RealmBrandingUpdate(
				null, null, null, null,
				null, null, null, null, null, null, null,
				null, null, invalidUrl, null
		);
		assertThatThrownBy(() -> this.service.save(this.realmId, termsUpdate))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"/support",
			"//evil.test/support",
			"http://acme.test/support",
			"javascript:alert(1)",
			"data:text/plain,help",
			"mailto:",
			"mailto:not-an-email"
	})
	void rejectsInvalidSupportUrls(String invalidUrl) {
		RealmBrandingUpdate supportUpdate = new RealmBrandingUpdate(
				null, null, null, null,
				null, null, null, null, null, null, null,
				invalidUrl, null, null, null
		);
		assertThatThrownBy(() -> this.service.save(this.realmId, supportUpdate))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void acceptsHttpsAndMailtoSupportUrls() {
		RealmBranding httpsSaved = this.service.save(this.realmId, new RealmBrandingUpdate(
				null, null, null, null,
				null, null, null, null, null, null, null,
				"https://support.acme.test/help", null, null, null
		));
		assertThat(httpsSaved.supportUrl()).isEqualTo("https://support.acme.test/help");

		RealmBranding mailtoSaved = this.service.save(this.realmId, new RealmBrandingUpdate(
				null, null, null, null,
				null, null, null, null, null, null, null,
				"mailto:help@acme.test?subject=Support", null, null, null
		));
		assertThat(mailtoSaved.supportUrl()).isEqualTo("mailto:help@acme.test?subject=Support");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"#fff",
			"#12345",
			"#1234567",
			"#zzzzzz",
			"2563eb",
			"rgb(0, 0, 0)",
			"#2563eb; } body { display: none; }",
			"#2563eb\n--background: red"
	})
	void rejectsInvalidHexColorsAndCssInjectionStrings(String invalidColor) {
		RealmBrandingUpdate update = new RealmBrandingUpdate(
				null, null, null, null,
				invalidColor, null, null, null, null, null, null,
				null, null, null, null
		);
		assertThatThrownBy(() -> this.service.save(this.realmId, update))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"none",
			"2xl",
			"10px",
			"md; } body { color: red; }"
	})
	void rejectsInvalidBorderRadiusValues(String invalidRadius) {
		RealmBrandingUpdate update = new RealmBrandingUpdate(
				null, null, null, null,
				null, null, null, null, null, null, invalidRadius,
				null, null, null, null
		);
		assertThatThrownBy(() -> this.service.save(this.realmId, update))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void enforcesPlainTextLimitsAndRejectsControlCharacters() {
		String tooLongDisplayName = "a".repeat(RealmBranding.MAX_DISPLAY_NAME_LENGTH + 1);
		assertThatThrownBy(() -> this.service.save(this.realmId, new RealmBrandingUpdate(
				tooLongDisplayName, null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null
		))).isInstanceOf(IllegalArgumentException.class);

		String tooLongFooter = "a".repeat(RealmBranding.MAX_FOOTER_TEXT_LENGTH + 1);
		assertThatThrownBy(() -> this.service.save(this.realmId, new RealmBrandingUpdate(
				null, null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, tooLongFooter
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> this.service.save(this.realmId, new RealmBrandingUpdate(
				"Acme\nCorp", null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null
		))).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void computesWcagPrimaryForegroundContrastAccurately() {
		// Dark backgrounds -> white foreground
		assertThat(RealmBranding.computePrimaryForeground("#000000")).isEqualTo("#ffffff");
		assertThat(RealmBranding.computePrimaryForeground("#1e293b")).isEqualTo("#ffffff");
		assertThat(RealmBranding.computePrimaryForeground("#2563eb")).isEqualTo("#ffffff");
		assertThat(RealmBranding.computePrimaryForeground("#dc2626")).isEqualTo("#ffffff");
		assertThat(RealmBranding.computePrimaryForeground("#0f766e")).isEqualTo("#ffffff");

		// Light backgrounds -> dark foreground
		assertThat(RealmBranding.computePrimaryForeground("#ffffff")).isEqualTo("#0a0a0a");
		assertThat(RealmBranding.computePrimaryForeground("#facc15")).isEqualTo("#0a0a0a");
		assertThat(RealmBranding.computePrimaryForeground("#e2e8f0")).isEqualTo("#0a0a0a");
		assertThat(RealmBranding.computePrimaryForeground("#a3e635")).isEqualTo("#0a0a0a");
		assertThat(RealmBranding.computePrimaryForeground("#38bdf8")).isEqualTo("#0a0a0a");
	}

	@Test
	void cachesBrandingPerRealmAndEvictsOnSaveAndReset() {
		when(this.repository.findByRealmId(this.realmId)).thenReturn(Optional.empty());

		// First call hits repository, second call hits Caffeine cache
		RealmBranding initial1 = this.service.getOrDefaults(this.realmId);
		RealmBranding initial2 = this.service.getOrDefaults(this.realmId);
		assertThat(initial1.isCustomized()).isFalse();
		assertThat(initial2.isCustomized()).isFalse();
		verify(this.repository, times(1)).findByRealmId(this.realmId);

		// Save evicts cache immediately
		RealmBranding saved = this.service.save(this.realmId, new RealmBrandingUpdate(
				"Acme", null, null, null,
				"#2563eb", null, null, null, null, null, "sharp",
				null, null, null, null
		));
		when(this.repository.findByRealmId(this.realmId)).thenReturn(Optional.of(saved));

		assertThat(this.service.getOrDefaults(this.realmId).primaryColorLight()).isEqualTo("#2563eb");
		assertThat(this.service.getOrDefaults(this.realmId).primaryColorLight()).isEqualTo("#2563eb");
		verify(this.repository, times(2)).findByRealmId(this.realmId);

		// Reset evicts cache immediately
		when(this.repository.findByRealmId(this.realmId)).thenReturn(Optional.empty());
		this.service.reset(this.realmId);
		verify(this.repository, times(1)).deleteByRealmId(this.realmId);

		assertThat(this.service.getOrDefaults(this.realmId).isCustomized()).isFalse();
		verify(this.repository, times(3)).findByRealmId(this.realmId);
	}

}
