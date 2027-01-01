package com.yigitucun.warden.branding.application;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.RealmBranding;
import org.jspecify.annotations.Nullable;
import org.springframework.context.MessageSource;
import org.springframework.stereotype.Service;

/**
 * Resolves customized auth-screen text overrides with fallback to Spring's {@link MessageSource}
 * and strict, single-pass, literal-only placeholder substitution.
 *
 * <p>Only the explicitly allowlisted placeholders ({@code ${realmName}}, {@code ${clientName}},
 * {@code ${organizationName}}, {@code ${connectionName}}) are substituted. No expression
 * evaluation (SpEL or otherwise), no recursive expansion, and no HTML unescaping ever occurs;
 * templates escape the returned plain text automatically via JTE.
 */
@Service
public class BrandingTextResolver {

	public static final List<String> ALLOWED_TEMPLATE_VARIABLES = List.of(
			"realmName",
			"clientName",
			"organizationName",
			"connectionName"
	);

	private static final Set<String> ALLOWED_VAR_SET = Set.copyOf(ALLOWED_TEMPLATE_VARIABLES);

	private final MessageSource messageSource;

	public BrandingTextResolver(MessageSource messageSource) {
		this.messageSource = messageSource;
	}

	public String resolve(
			@Nullable RealmBranding realmBranding,
			@Nullable Locale locale,
			String screen,
			String fieldKey,
			String defaultMessageKey,
			@Nullable Map<String, String> templateVars
	) {
		return resolve(realmBranding, locale, screen, fieldKey, defaultMessageKey, templateVars, (Object[]) null);
	}

	public String resolve(
			@Nullable RealmBranding realmBranding,
			@Nullable Locale locale,
			String screen,
			String fieldKey,
			String defaultMessageKey,
			@Nullable Map<String, String> templateVars,
			Object @Nullable ... defaultMessageArgs
	) {
		Optional<String> custom = resolveOverride(realmBranding, locale, screen, fieldKey, templateVars);
		if (custom.isPresent()) {
			return custom.get();
		}
		Locale effectiveLocale = locale != null ? locale : Locale.ENGLISH;
		return this.messageSource.getMessage(defaultMessageKey, defaultMessageArgs, defaultMessageKey, effectiveLocale);
	}

	public static String resolveEffectiveDisplayName(
			@Nullable RealmBranding branding,
			@Nullable String realmDisplayName,
			@Nullable String orgDisplayName,
			@Nullable String fallback
	) {
		return RealmBranding.resolveEffectiveDisplayName(branding, realmDisplayName, orgDisplayName, fallback);
	}

	public static Optional<String> resolveOverride(
			@Nullable RealmBranding realmBranding,
			@Nullable Locale locale,
			String screen,
			String fieldKey,
			@Nullable Map<String, String> templateVars
	) {
		if (realmBranding == null) {
			return Optional.empty();
		}
		BrandingTextOverrides overrides = realmBranding.textOverrides();
		if (overrides == null || overrides.isEmpty()) {
			return Optional.empty();
		}
		return overrides.findOverride(locale, screen, fieldKey)
				.map(raw -> interpolate(raw, templateVars));
	}

	public static String resolveOrLiteral(
			@Nullable RealmBranding realmBranding,
			@Nullable Locale locale,
			String screen,
			String fieldKey,
			String defaultLiteral,
			@Nullable Map<String, String> templateVars
	) {
		return resolveOverride(realmBranding, locale, screen, fieldKey, templateVars)
				.orElse(defaultLiteral != null ? defaultLiteral : "");
	}

	/**
	 * Performs strict single-pass, literal-only substitution for allowlisted
	 * {@code ${...}} tokens. Substituted values are never re-scanned and unknown
	 * tokens are left untouched as literal text.
	 */
	public static String interpolate(String template, @Nullable Map<String, String> templateVars) {
		if (template == null || template.isEmpty() || !template.contains("${")) {
			return template != null ? template : "";
		}
		Map<String, String> vars = templateVars != null ? templateVars : Map.of();
		StringBuilder out = new StringBuilder(template.length() + 16);
		int len = template.length();
		int idx = 0;
		while (idx < len) {
			int start = template.indexOf("${", idx);
			if (start < 0) {
				out.append(template, idx, len);
				break;
			}
			out.append(template, idx, start);
			int end = template.indexOf('}', start + 2);
			if (end < 0) {
				out.append(template, start, len);
				break;
			}
			String tokenName = template.substring(start + 2, end);
			if (ALLOWED_VAR_SET.contains(tokenName)) {
				String replacement = vars.get(tokenName);
				if (replacement != null) {
					out.append(replacement);
				}
				idx = end + 1;
			}
			else {
				// Leave unapproved or arbitrary tokens completely untouched as literal text.
				out.append("${");
				idx = start + 2;
			}
		}
		return out.toString();
	}

}
