package com.yigitucun.warden.security.application;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class SafeRedirectValidatorTest {

	@Test
	void sanitizeRelativePathAllowsSafeSingleSlashPaths() {
		assertThat(SafeRedirectValidator.sanitizeRelativePath("/", "/fallback")).isEqualTo("/");
		assertThat(SafeRedirectValidator.sanitizeRelativePath("/admin", "/fallback")).isEqualTo("/admin");
		assertThat(SafeRedirectValidator.sanitizeRelativePath(
				"/realms/acme/oauth2/authorize?client_id=app&scope=openid", "/fallback"))
				.isEqualTo("/realms/acme/oauth2/authorize?client_id=app&scope=openid");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"",
			"   ",
			"//evil.com",
			"//evil.com/path",
			"/\\evil.com",
			"\\evil.com",
			"javascript:alert(1)",
			"data:text/html,<script>alert(1)</script>",
			"https://evil.com/phish",
			"http://evil.com/phish",
			"evil.com/path",
			"/admin\r\nSet-Cookie: session=evil",
			"/admin\nLocation: https://evil.com",
			"/<img onerror=alert(1)>"
	})
	void sanitizeRelativePathRejectsMaliciousTargets(String candidate) {
		assertThat(SafeRedirectValidator.sanitizeRelativePath(candidate, "/")).isEqualTo("/");
	}

	@Test
	void extractSafeRelativePathFromSavedRequestStripsUntrustedHostAndPreservesPathAndQuery() {
		assertThat(SafeRedirectValidator.extractSafeRelativePathFromSavedRequest(
				"https://evil.example/realms/acme/oauth2/authorize?client_id=app", ""))
				.isEqualTo("/realms/acme/oauth2/authorize?client_id=app");
		assertThat(SafeRedirectValidator.extractSafeRelativePathFromSavedRequest(
				"http://localhost:8080/realms/acme/account?continue", ""))
				.isEqualTo("/realms/acme/account?continue");
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"http://localhost/.well-known/appspecific/com.chrome.devtools.json",
			"http://localhost/favicon.ico",
			"http://localhost/robots.txt",
			"http://localhost/error",
			"http://localhost/error/404",
			"http://localhost//evil.com",
			"http://localhost/\\evil.com",
			"//evil.com/phish",
			"javascript:alert(1)",
			"http://localhost/admin\r\nX-Injected: 1"
	})
	void extractSafeRelativePathFromSavedRequestRejectsIgnoredAndMaliciousUrls(String savedUrl) {
		assertThat(SafeRedirectValidator.extractSafeRelativePathFromSavedRequest(savedUrl, "")).isNull();
	}

	@Test
	void resolvePostLoginRedirectEnforcesExternalAllowFlag() {
		assertThat(SafeRedirectValidator.resolvePostLoginRedirect("https://evil.com/steal", false, "/"))
				.isEqualTo("/");
		assertThat(SafeRedirectValidator.resolvePostLoginRedirect("https://grafana.acme.test/dash", true, "/"))
				.isEqualTo("https://grafana.acme.test/dash");
		assertThat(SafeRedirectValidator.resolvePostLoginRedirect("javascript:alert(1)", true, "/"))
				.isEqualTo("/");
		assertThat(SafeRedirectValidator.resolvePostLoginRedirect("//evil.com", true, "/"))
				.isEqualTo("/");
		assertThat(SafeRedirectValidator.resolvePostLoginRedirect("/\\evil.com", true, "/"))
				.isEqualTo("/");
	}

}
