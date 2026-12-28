package com.yigitucun.warden.web;

import java.util.Locale;

import gg.jte.support.LocalizationSupport;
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

	public String languageCode() {
		return "tr".equalsIgnoreCase(resolveLocale().getLanguage()) ? "tr" : "en";
	}

	private Locale resolveLocale() {
		LocaleContext context = LocaleContextHolder.getLocaleContext();
		if (context != null && context.getLocale() != null) {
			return context.getLocale();
		}
		return Locale.ENGLISH;
	}

}
