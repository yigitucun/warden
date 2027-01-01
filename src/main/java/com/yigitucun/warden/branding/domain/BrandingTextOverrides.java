package com.yigitucun.warden.branding.domain;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonValue;
import org.jspecify.annotations.Nullable;

/**
 * Structured per-locale, per-screen, per-field text overrides stored as JSONB in
 * {@code realm_branding.text_overrides}.
 *
 * <p>JSON representation: {@code { "<locale>": { "<screen>": { "<fieldKey>": "<text>" } } }}.
 */
public record BrandingTextOverrides(
		@JsonValue Map<String, Map<String, Map<String, String>>> locales
) {

	public static final String DEFAULT_LOCALE = "en";
	public static final int MAX_VALUE_LENGTH = 500;
	public static final int MAX_JSON_BYTES = 65_536;
	public static final int MAX_LOCALES = 20;

	public static final List<String> SUPPORTED_LOCALES = List.of("en", "tr");

	public static final Pattern LOCALE_KEY_PATTERN = Pattern.compile("^[a-z]{2}(?:-[a-z0-9]{2,8})?$");

	public static final List<String> STUDIO_SCREENS = List.of(
			"login",
			"signup",
			"mfa",
			"passkey",
			"passwordless",
			"forgot-password",
			"consent",
			"device-code"
	);

	public static final List<String> SUPPORTED_SCREENS = List.of(
			"login",
			"signup",
			"mfa",
			"passkey",
			"passwordless",
			"forgot-password",
			"reset-password",
			"consent",
			"device-code",
			"organization"
	);

	public static final Set<String> ALLOWED_SCREENS = Set.copyOf(SUPPORTED_SCREENS);

	public static final List<String> SUPPORTED_FIELDS = List.of(
			"pageTitle",
			"title",
			"description",
			"buttonText",
			"secondaryButtonText",
			"separatorText",
			"federatedConnectionButtonText",
			"passkeyButtonText",
			"passwordlessButtonText",
			"organizationButtonText",
			"forgotPasswordText",
			"footerText",
			"footerLinkText",
			"backToLoginText",
			"usernameLabel",
			"usernamePlaceholder",
			"passwordLabel",
			"passwordPlaceholder",
			"emailLabel",
			"emailPlaceholder",
			"codeLabel",
			"codePlaceholder",
			"identifierLabel",
			"identifierPlaceholder"
	);

	public static final Set<String> ALLOWED_FIELDS = Set.copyOf(SUPPORTED_FIELDS);

	public static final Map<String, List<String>> STUDIO_SCREEN_FIELDS = buildStudioScreenFields();

	private static final BrandingTextOverrides EMPTY = new BrandingTextOverrides(Map.of());

	public BrandingTextOverrides {
		locales = copyUnmodifiable(locales);
	}

	@JsonCreator(mode = JsonCreator.Mode.DELEGATING)
	public static BrandingTextOverrides of(@Nullable Map<String, Map<String, Map<String, String>>> raw) {
		if (raw == null || raw.isEmpty()) {
			return EMPTY;
		}
		return new BrandingTextOverrides(raw);
	}

	public static BrandingTextOverrides empty() {
		return EMPTY;
	}

	@JsonIgnore
	public boolean isEmpty() {
		return this.locales.isEmpty();
	}

	@JsonIgnore
	public int totalOverrideCount() {
		int count = 0;
		for (Map<String, Map<String, String>> screens : this.locales.values()) {
			for (Map<String, String> fields : screens.values()) {
				for (String value : fields.values()) {
					if (value != null && !value.isBlank()) {
						count++;
					}
				}
			}
		}
		return count;
	}

	@JsonIgnore
	public int countForLocale(@Nullable String localeKey) {
		if (localeKey == null || localeKey.isBlank()) {
			return 0;
		}
		Map<String, Map<String, String>> screens = this.locales.get(localeKey.trim().toLowerCase(Locale.ROOT));
		if (screens == null || screens.isEmpty()) {
			return 0;
		}
		int count = 0;
		for (Map<String, String> fields : screens.values()) {
			for (String value : fields.values()) {
				if (value != null && !value.isBlank()) {
					count++;
				}
			}
		}
		return count;
	}

	public static List<String> fieldsForStudioScreen(String screen) {
		if (screen == null) {
			return List.of();
		}
		return STUDIO_SCREEN_FIELDS.getOrDefault(screen.trim().toLowerCase(Locale.ROOT), List.of());
	}

	public Optional<String> findOverride(@Nullable Locale locale, String screen, String fieldKey) {
		if (this.locales.isEmpty() || screen == null || fieldKey == null) {
			return Optional.empty();
		}
		String normalizedScreen = screen.trim().toLowerCase(Locale.ROOT);
		String normalizedField = fieldKey.trim();
		if (locale != null) {
			String tag = locale.toLanguageTag().toLowerCase(Locale.ROOT);
			String byTag = lookupExact(tag, normalizedScreen, normalizedField);
			if (byTag != null) {
				return Optional.of(byTag);
			}
			String lang = locale.getLanguage().toLowerCase(Locale.ROOT);
			if (!lang.isEmpty() && !lang.equals(tag)) {
				String byLang = lookupExact(lang, normalizedScreen, normalizedField);
				if (byLang != null) {
					return Optional.of(byLang);
				}
			}
		}
		String byDefault = lookupExact(DEFAULT_LOCALE, normalizedScreen, normalizedField);
		return Optional.ofNullable(byDefault);
	}

	private @Nullable String lookupExact(String localeKey, String screen, String fieldKey) {
		Map<String, Map<String, String>> screens = this.locales.get(localeKey);
		if (screens == null) {
			return null;
		}
		Map<String, String> fields = screens.get(screen);
		if (fields == null) {
			return null;
		}
		String value = fields.get(fieldKey);
		return (value != null && !value.isBlank()) ? value : null;
	}

	public static BrandingTextOverrides validateAndNormalize(@Nullable BrandingTextOverrides input) {
		if (input == null || input.locales().isEmpty()) {
			return EMPTY;
		}
		if (input.locales().size() > MAX_LOCALES) {
			throw new IllegalArgumentException("Text overrides must not exceed " + MAX_LOCALES + " locales");
		}
		Map<String, Map<String, Map<String, String>>> normalizedLocales = new LinkedHashMap<>();
		for (Map.Entry<String, Map<String, Map<String, String>>> localeEntry : input.locales().entrySet()) {
			String rawLocale = localeEntry.getKey();
			if (rawLocale == null || rawLocale.isBlank()) {
				throw new IllegalArgumentException("Text override locale key must not be blank");
			}
			String localeKey = rawLocale.trim().toLowerCase(Locale.ROOT).replace('_', '-');
			if (!LOCALE_KEY_PATTERN.matcher(localeKey).matches()) {
				throw new IllegalArgumentException("Invalid text override locale key: " + rawLocale);
			}
			Map<String, Map<String, String>> rawScreens = localeEntry.getValue();
			if (rawScreens == null || rawScreens.isEmpty()) {
				continue;
			}
			Map<String, Map<String, String>> normalizedScreens = new LinkedHashMap<>();
			for (Map.Entry<String, Map<String, String>> screenEntry : rawScreens.entrySet()) {
				String rawScreen = screenEntry.getKey();
				if (rawScreen == null || rawScreen.isBlank()) {
					throw new IllegalArgumentException("Text override screen key must not be blank");
				}
				String screenKey = rawScreen.trim().toLowerCase(Locale.ROOT);
				if (!ALLOWED_SCREENS.contains(screenKey)) {
					throw new IllegalArgumentException("Unsupported text override screen: " + rawScreen);
				}
				Map<String, String> rawFields = screenEntry.getValue();
				if (rawFields == null || rawFields.isEmpty()) {
					continue;
				}
				Map<String, String> normalizedFields = new LinkedHashMap<>();
				for (Map.Entry<String, String> fieldEntry : rawFields.entrySet()) {
					String rawField = fieldEntry.getKey();
					if (rawField == null || rawField.isBlank()) {
						throw new IllegalArgumentException("Text override field key must not be blank");
					}
					String fieldKey = rawField.trim();
					if (!ALLOWED_FIELDS.contains(fieldKey)) {
						throw new IllegalArgumentException("Unsupported text override field: " + rawField);
					}
					String rawValue = fieldEntry.getValue();
					if (rawValue == null) {
						continue;
					}
					String trimmed = rawValue.trim();
					if (trimmed.isEmpty()) {
						continue;
					}
					if (containsControlChars(trimmed)) {
						throw new IllegalArgumentException(
								"Text override '" + screenKey + "." + fieldKey + "' must not contain control characters");
					}
					if (trimmed.length() > MAX_VALUE_LENGTH) {
						throw new IllegalArgumentException(
								"Text override '" + screenKey + "." + fieldKey + "' must not exceed "
										+ MAX_VALUE_LENGTH + " characters");
					}
					normalizedFields.put(fieldKey, trimmed);
				}
				if (!normalizedFields.isEmpty()) {
					normalizedScreens.put(screenKey, normalizedFields);
				}
			}
			if (!normalizedScreens.isEmpty()) {
				normalizedLocales.put(localeKey, normalizedScreens);
			}
		}
		if (normalizedLocales.isEmpty()) {
			return EMPTY;
		}
		BrandingTextOverrides normalized = new BrandingTextOverrides(normalizedLocales);
		// Enforce total serialized JSON size bound (64 KB)
		BrandingJsonCodec.textOverridesToJson(normalized);
		return normalized;
	}

	private static Map<String, List<String>> buildStudioScreenFields() {
		Map<String, List<String>> schema = new LinkedHashMap<>();
		schema.put("login", List.of(
				"pageTitle",
				"title",
				"description",
				"buttonText",
				"usernameLabel",
				"usernamePlaceholder",
				"passwordLabel",
				"passwordPlaceholder",
				"forgotPasswordText",
				"separatorText",
				"federatedConnectionButtonText",
				"organizationButtonText",
				"footerText",
				"footerLinkText",
				"passkeyButtonText",
				"passwordlessButtonText",
				"identifierLabel",
				"identifierPlaceholder"
		));
		schema.put("signup", List.of(
				"pageTitle",
				"title",
				"description",
				"buttonText",
				"usernameLabel",
				"usernamePlaceholder",
				"emailLabel",
				"emailPlaceholder",
				"passwordLabel",
				"passwordPlaceholder",
				"separatorText",
				"federatedConnectionButtonText",
				"footerText",
				"footerLinkText"
		));
		schema.put("mfa", List.of(
				"pageTitle",
				"title",
				"description",
				"codeLabel",
				"codePlaceholder",
				"buttonText",
				"backToLoginText"
		));
		schema.put("passkey", List.of(
				"pageTitle",
				"title",
				"description",
				"buttonText",
				"secondaryButtonText"
		));
		schema.put("passwordless", List.of(
				"pageTitle",
				"title",
				"description",
				"emailLabel",
				"emailPlaceholder",
				"codeLabel",
				"buttonText",
				"backToLoginText"
		));
		schema.put("forgot-password", List.of(
				"pageTitle",
				"title",
				"description",
				"emailLabel",
				"emailPlaceholder",
				"buttonText",
				"backToLoginText"
		));
		schema.put("consent", List.of(
				"pageTitle",
				"title",
				"description",
				"buttonText",
				"secondaryButtonText"
		));
		schema.put("device-code", List.of(
				"pageTitle",
				"title",
				"description",
				"codeLabel",
				"codePlaceholder",
				"buttonText",
				"secondaryButtonText"
		));
		return Collections.unmodifiableMap(schema);
	}

	private static boolean containsControlChars(String value) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch < 0x20 || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	private static Map<String, Map<String, Map<String, String>>> copyUnmodifiable(
			@Nullable Map<String, Map<String, Map<String, String>>> source
	) {
		if (source == null || source.isEmpty()) {
			return Map.of();
		}
		Map<String, Map<String, Map<String, String>>> localeCopy = new LinkedHashMap<>();
		for (Map.Entry<String, Map<String, Map<String, String>>> localeEntry : source.entrySet()) {
			if (localeEntry.getKey() == null || localeEntry.getValue() == null) {
				continue;
			}
			Map<String, Map<String, String>> screenCopy = new LinkedHashMap<>();
			for (Map.Entry<String, Map<String, String>> screenEntry : localeEntry.getValue().entrySet()) {
				if (screenEntry.getKey() == null || screenEntry.getValue() == null) {
					continue;
				}
				Map<String, String> fieldCopy = new LinkedHashMap<>();
				for (Map.Entry<String, String> fieldEntry : screenEntry.getValue().entrySet()) {
					if (fieldEntry.getKey() != null && fieldEntry.getValue() != null) {
						fieldCopy.put(fieldEntry.getKey(), fieldEntry.getValue());
					}
				}
				screenCopy.put(screenEntry.getKey(), Collections.unmodifiableMap(fieldCopy));
			}
			localeCopy.put(localeEntry.getKey(), Collections.unmodifiableMap(screenCopy));
		}
		return Collections.unmodifiableMap(localeCopy);
	}

}
