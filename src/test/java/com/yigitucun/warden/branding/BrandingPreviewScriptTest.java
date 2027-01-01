package com.yigitucun.warden.branding;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

class BrandingPreviewScriptTest {

	@Test
	void brandingPreviewScriptAvoidsUnsafeHtmlSinksAndValidatesImageElements() throws IOException {
		ClassPathResource scriptResource = new ClassPathResource("static/js/branding-preview.js");
		assertThat(scriptResource.exists()).isTrue();
		String script = scriptResource.getContentAsString(StandardCharsets.UTF_8);

		assertThat(script).doesNotContain("innerHTML");
		assertThat(script).doesNotContain("outerHTML");
		assertThat(script).doesNotContain("insertAdjacentHTML");
		assertThat(script).doesNotContain("document.write");
		assertThat(script).contains("imgEl instanceof HTMLImageElement");
		assertThat(script).contains("imgEl.setAttribute('src', safeUrl)");
		assertThat(script).contains("parsed.protocol !== 'https:'");
	}

	@Test
	void brandingStudioScriptAvoidsUnsafeSinksAndUsesCspSafeFontFaceApi() throws IOException {
		ClassPathResource scriptResource = new ClassPathResource("static/js/branding-studio.js");
		assertThat(scriptResource.exists()).isTrue();
		String script = scriptResource.getContentAsString(StandardCharsets.UTF_8);

		assertThat(script).doesNotContain("innerHTML");
		assertThat(script).doesNotContain("outerHTML");
		assertThat(script).doesNotContain("insertAdjacentHTML");
		assertThat(script).doesNotContain("document.write");
		assertThat(script).doesNotContain("createElement('style')");
		assertThat(script).doesNotContain("createElement(\"style\")");
		assertThat(script).contains("imgEl instanceof HTMLImageElement");
		assertThat(script).contains("imgEl.setAttribute('src', safeUrl)");
		assertThat(script).contains("parsed.protocol !== 'https:'");
		assertThat(script).contains("new FontFace(");
		assertThat(script).contains("document.fonts.add(face)");
		assertThat(script).contains("beforeunload");
	}

	@Test
	void textStudioScriptAvoidsUnsafeHtmlSinksAndUsesTextContent() throws IOException {
		ClassPathResource scriptResource = new ClassPathResource("static/js/text-studio.js");
		assertThat(scriptResource.exists()).isTrue();
		String script = scriptResource.getContentAsString(StandardCharsets.UTF_8);

		assertThat(script).doesNotContain("innerHTML");
		assertThat(script).doesNotContain("outerHTML");
		assertThat(script).doesNotContain("insertAdjacentHTML");
		assertThat(script).doesNotContain("document.write");
		assertThat(script).doesNotContain("createElement('style')");
		assertThat(script).doesNotContain("createElement(\"style\")");
		assertThat(script).contains(".textContent =");
		assertThat(script).contains("imgEl instanceof HTMLImageElement");
		assertThat(script).contains("imgEl.setAttribute('src', safeUrl)");
		assertThat(script).contains("beforeunload");
	}

	@Test
	void brandingHubScriptAvoidsUnsafeHtmlSinksAndValidatesImageElements() throws IOException {
		ClassPathResource scriptResource = new ClassPathResource("static/js/branding-hub.js");
		assertThat(scriptResource.exists()).isTrue();
		String script = scriptResource.getContentAsString(StandardCharsets.UTF_8);

		assertThat(script).doesNotContain("innerHTML");
		assertThat(script).doesNotContain("outerHTML");
		assertThat(script).doesNotContain("insertAdjacentHTML");
		assertThat(script).doesNotContain("document.write");
		assertThat(script).doesNotContain("createElement('style')");
		assertThat(script).doesNotContain("createElement(\"style\")");
		assertThat(script).doesNotContain("setAttribute('src'");
		assertThat(script).doesNotContain("setAttribute(\"src\"");
		assertThat(script).contains(".textContent =");
		assertThat(script).contains("imgEl instanceof HTMLImageElement");
		assertThat(script).contains("document.createElement('img')");
		assertThat(script).contains("parsed.protocol !== 'https:'");
	}

	@Test
	void wardenUiScriptAvoidsUnsafeHtmlSinksAndUsesSafeOrgLogoImageCreation() throws IOException {
		ClassPathResource scriptResource = new ClassPathResource("static/js/warden-ui.js");
		assertThat(scriptResource.exists()).isTrue();
		String script = scriptResource.getContentAsString(StandardCharsets.UTF_8);

		assertThat(script).doesNotContain("innerHTML");
		assertThat(script).doesNotContain("outerHTML");
		assertThat(script).doesNotContain("insertAdjacentHTML");
		assertThat(script).doesNotContain("document.write");
		assertThat(script).doesNotContain("setAttribute('src'");
		assertThat(script).doesNotContain("setAttribute(\"src\"");
		assertThat(script).contains("function toSafeOrgLogoUrl(");
		assertThat(script).contains("imgEl instanceof HTMLImageElement");
		assertThat(script).contains("document.createElement('img')");
		assertThat(script).contains("parsed.protocol !== 'https:'");
		assertThat(script).contains("parsed.username || parsed.password");
	}

	@Test
	void compiledMainCssHidesLogoBrandRowWhenLogoPositionIsNoneOutsideLayers() throws IOException {
		ClassPathResource cssResource = new ClassPathResource("static/css/main.css");
		assertThat(cssResource.exists()).isTrue();
		String css = cssResource.getContentAsString(StandardCharsets.UTF_8);

		assertThat(css).contains(".wb-auth-page[data-logo-position=none] .wb-auth-brand");
		assertThat(css).contains("--color-card-foreground:var(--card-foreground)");
		assertThat(css).contains("--color-border:var(--border)");
		assertThat(css).contains("--color-destructive:var(--destructive)");
		assertThat(css).contains(".wb-auth-card .alert[data-variant=destructive]");
		assertThat(css).contains(".wb-auth-card .alert[data-variant=success]");
		assertThat(css).contains("--wb-error");
		assertThat(css).contains("--wb-success");
	}

}
