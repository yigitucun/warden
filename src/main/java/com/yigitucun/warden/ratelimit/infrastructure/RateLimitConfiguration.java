package com.yigitucun.warden.ratelimit.infrastructure;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpTracker;
import com.yigitucun.warden.ratelimit.web.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.web.WardenLocalizer;
import gg.jte.TemplateEngine;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.LocaleResolver;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(WardenRateLimitProperties.class)
public class RateLimitConfiguration {

	@Bean
	public RateLimiter rateLimiter(WardenRateLimitProperties properties) {
		return new CaffeineRateLimiter(properties);
	}

	@Bean
	public SuspiciousIpTracker suspiciousIpTracker(WardenRateLimitProperties properties) {
		return new CaffeineSuspiciousIpTracker(properties.getSuspiciousIpMaxEntries());
	}

	@Bean
	public RateLimitingFilter rateLimitingFilter(
			WardenRateLimitProperties properties,
			RateLimiter rateLimiter,
			AuditLogService auditLogService,
			RealmService realmService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		return new RateLimitingFilter(
				properties,
				rateLimiter,
				auditLogService,
				realmService,
				templateEngine,
				localizer,
				localeResolver
		);
	}

	@Bean
	public FilterRegistrationBean<RateLimitingFilter> rateLimitingFilterRegistration(RateLimitingFilter filter) {
		FilterRegistrationBean<RateLimitingFilter> registration = new FilterRegistrationBean<>(filter);
		registration.setEnabled(false);
		return registration;
	}

}
