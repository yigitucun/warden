package com.yigitucun.warden.web;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import com.yigitucun.warden.branding.application.BrandingTextResolver;
import com.yigitucun.warden.branding.domain.RealmBranding;
import gg.jte.support.LocalizationSupport;
import org.jspecify.annotations.Nullable;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContext;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.stereotype.Component;

@Component
public class WardenLocalizer implements LocalizationSupport {

	private final MessageSource messageSource;

	public WardenLocalizer(MessageSource messageSource) {
		this.messageSource = messageSource;
	}

	@Override
	public String lookup(String key) {
		return this.messageSource.getMessage(key, null, key, resolveLocale());
	}

	public String text(String key, Object... args) {
		return this.messageSource.getMessage(key, args, key, resolveLocale());
	}

	public String textForLocale(@Nullable Locale locale, String key, Object... args) {
		Locale effective = locale != null ? locale : Locale.ENGLISH;
		return this.messageSource.getMessage(key, args, key, effective);
	}

	public String languageCode() {
		return "tr".equalsIgnoreCase(resolveLocale().getLanguage()) ? "tr" : "en";
	}

	public Locale locale() {
		return resolveLocale();
	}

	public String effectiveBrandName(
			@Nullable RealmBranding branding,
			@Nullable String realmDisplayName
	) {
		return RealmBranding.resolveEffectiveDisplayName(branding, realmDisplayName, null, text("app.name"));
	}

	public String effectiveBrandName(
			@Nullable RealmBranding branding,
			@Nullable String realmDisplayName,
			@Nullable String orgDisplayName
	) {
		return RealmBranding.resolveEffectiveDisplayName(branding, realmDisplayName, orgDisplayName, text("app.name"));
	}

	public String brandingText(
			@Nullable RealmBranding branding,
			String screen,
			String fieldKey,
			String defaultMessageKey,
			@Nullable Map<String, String> vars,
			Object... defaultArgs
	) {
		return BrandingTextResolver.resolveOverride(branding, resolveLocale(), screen, fieldKey, vars)
				.orElseGet(() -> this.messageSource.getMessage(defaultMessageKey, defaultArgs, defaultMessageKey, resolveLocale()));
	}

	public String brandingTextWithSecondaryScreen(
			@Nullable RealmBranding branding,
			String primaryScreen,
			String primaryFieldKey,
			String secondaryScreen,
			String secondaryFieldKey,
			String defaultMessageKey,
			@Nullable Map<String, String> vars,
			Object... defaultArgs
	) {
		Locale current = resolveLocale();
		return BrandingTextResolver.resolveOverride(branding, current, primaryScreen, primaryFieldKey, vars)
				.or(() -> BrandingTextResolver.resolveOverride(branding, current, secondaryScreen, secondaryFieldKey, vars))
				.orElseGet(() -> this.messageSource.getMessage(defaultMessageKey, defaultArgs, defaultMessageKey, current));
	}

	public String brandingLiteral(
			@Nullable RealmBranding branding,
			String screen,
			String fieldKey,
			String defaultLiteral,
			@Nullable Map<String, String> vars
	) {
		return BrandingTextResolver.resolveOrLiteral(branding, resolveLocale(), screen, fieldKey, defaultLiteral, vars);
	}

	public static Map<String, String> brandingVars(
			@Nullable String realmName,
			@Nullable String clientName,
			@Nullable String organizationName,
			@Nullable String connectionName
	) {
		Map<String, String> vars = new LinkedHashMap<>(4);
		if (realmName != null && !realmName.isBlank()) {
			vars.put("realmName", realmName);
		}
		if (clientName != null && !clientName.isBlank()) {
			vars.put("clientName", clientName);
		}
		if (organizationName != null && !organizationName.isBlank()) {
			vars.put("organizationName", organizationName);
		}
		if (connectionName != null && !connectionName.isBlank()) {
			vars.put("connectionName", connectionName);
		}
		return vars;
	}

	private Locale resolveLocale() {
		LocaleContext context = LocaleContextHolder.getLocaleContext();
		if (context != null && context.getLocale() != null) {
			return context.getLocale();
		}
		return Locale.ENGLISH;
	}

}
