package com.yigitucun.warden.web;

import gg.jte.support.LocalizationSupport;
import org.springframework.context.MessageSource;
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
		return this.messageSource.getMessage(key, null, key, LocaleContextHolder.getLocale());
	}

	public String text(String key, Object... args) {
		return this.messageSource.getMessage(key, args, key, LocaleContextHolder.getLocale());
	}

}
