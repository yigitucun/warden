package com.yigitucun.warden.accesscontrol.application;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import com.yigitucun.warden.accesscontrol.infrastructure.AccessControlRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

/**
 * Zero-network disposable email domain checker backed by a compact bundled classpath list.
 *
 * <p>Registered for GraalVM Native Image via {@code AccessControlRuntimeHints}.
 */
@ImportRuntimeHints(AccessControlRuntimeHints.class)
@Component
public class DisposableEmailChecker {

	public static final String RESOURCE_PATH = "security/disposable-email-domains.txt";

	private final Set<String> disposableDomains;

	public DisposableEmailChecker() {
		this(RESOURCE_PATH);
	}

	DisposableEmailChecker(String resourcePath) {
		this.disposableDomains = loadDomains(resourcePath);
	}

	DisposableEmailChecker(Set<String> domains) {
		Set<String> normalized = new HashSet<>();
		if (domains != null) {
			for (String domain : domains) {
				if (domain != null && !domain.isBlank()) {
					normalized.add(EmailIdentifierNormalizer.stripTrailingDots(domain.trim().toLowerCase(Locale.ROOT)));
				}
			}
		}
		this.disposableDomains = Set.copyOf(normalized);
	}

	public boolean isDisposable(String emailOrDomain) {
		if (emailOrDomain == null || emailOrDomain.isBlank()) {
			return false;
		}
		String trimmed = emailOrDomain.trim().toLowerCase(Locale.ROOT);
		String domain = trimmed.contains("@")
				? EmailIdentifierNormalizer.extractDomain(trimmed)
				: EmailIdentifierNormalizer.stripTrailingDots(trimmed);
		if (domain == null || domain.isEmpty()) {
			return false;
		}
		String candidate = domain;
		while (!candidate.isEmpty()) {
			if (this.disposableDomains.contains(candidate)) {
				return true;
			}
			int dotIndex = candidate.indexOf('.');
			if (dotIndex < 0 || dotIndex >= candidate.length() - 1) {
				break;
			}
			candidate = candidate.substring(dotIndex + 1);
		}
		return false;
	}

	public int domainCount() {
		return this.disposableDomains.size();
	}

	private static Set<String> loadDomains(String resourcePath) {
		ClassPathResource resource = new ClassPathResource(resourcePath);
		Set<String> domains = new HashSet<>();
		try (BufferedReader reader = new BufferedReader(
				new InputStreamReader(resource.getInputStream(), StandardCharsets.UTF_8))) {
			String line;
			while ((line = reader.readLine()) != null) {
				String trimmed = line.trim().toLowerCase(Locale.ROOT);
				if (trimmed.isEmpty() || trimmed.startsWith("#")) {
					continue;
				}
				String normalized = EmailIdentifierNormalizer.stripTrailingDots(trimmed);
				if (!normalized.isEmpty()) {
					domains.add(normalized);
				}
			}
		}
		catch (IOException ex) {
			throw new UncheckedIOException("Failed to load disposable email domain list from " + resourcePath, ex);
		}
		return Set.copyOf(domains);
	}

}
