package com.yigitucun.warden.web;

import java.time.Duration;
import java.util.Locale;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.LocaleResolver;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.i18n.CookieLocaleResolver;
import org.springframework.web.servlet.i18n.LocaleChangeInterceptor;

@Configuration(proxyBeanMethods = false)
public class WardenLocaleConfiguration implements WebMvcConfigurer {

	public static final String LANGUAGE_COOKIE_NAME = "WARDEN_LANG";

	private final WardenWebModelAdvice webModelAdvice;

	public WardenLocaleConfiguration(WardenWebModelAdvice webModelAdvice) {
		this.webModelAdvice = webModelAdvice;
	}

	@Bean
	public LocaleResolver localeResolver() {
		CookieLocaleResolver resolver = new CookieLocaleResolver(LANGUAGE_COOKIE_NAME);
		resolver.setDefaultLocale(Locale.ENGLISH);
		resolver.setCookiePath("/");
		resolver.setCookieMaxAge(Duration.ofDays(365));
		resolver.setCookieSameSite("Lax");
		resolver.setCookieHttpOnly(false);
		return resolver;
	}

	@Override
	public void addInterceptors(InterceptorRegistry registry) {
		LocaleChangeInterceptor interceptor = new LocaleChangeInterceptor();
		interceptor.setParamName("lang");
		registry.addInterceptor(interceptor);
		registry.addInterceptor(this.webModelAdvice);
	}

}
