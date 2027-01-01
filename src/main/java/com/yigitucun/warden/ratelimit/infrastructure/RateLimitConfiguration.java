package com.yigitucun.warden.ratelimit.infrastructure;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpTracker;
import com.yigitucun.warden.ratelimit.filter.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.web.SecurityErrorResponseWriter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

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
			SecurityErrorResponseWriter errorResponseWriter,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		return new RateLimitingFilter(
				properties,
				rateLimiter,
				auditLogService,
				realmService,
				errorResponseWriter,
				meterRegistryProvider.getIfAvailable()
		);
	}

	@Bean
	public FilterRegistrationBean<RateLimitingFilter> rateLimitingFilterRegistration(RateLimitingFilter filter) {
		FilterRegistrationBean<RateLimitingFilter> registration = new FilterRegistrationBean<>(filter);
		registration.setEnabled(false);
		return registration;
	}

}
