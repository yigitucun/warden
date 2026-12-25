package com.yigitucun.warden.attackprotection.infrastructure;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.web.IpBlockEnforcementFilter;
import com.yigitucun.warden.attackprotection.web.TurnstileLoginFilter;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.web.WardenLocalizer;
import gg.jte.TemplateEngine;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.LocaleResolver;

@Configuration(proxyBeanMethods = false)
public class AttackProtectionConfiguration {

	@Bean
	public IpBlockEnforcementFilter ipBlockEnforcementFilter(
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			RealmService realmService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		return new IpBlockEnforcementFilter(
				policyService,
				securityEventRecorder,
				realmService,
				templateEngine,
				localizer,
				localeResolver
		);
	}

	@Bean
	public FilterRegistrationBean<IpBlockEnforcementFilter> ipBlockEnforcementFilterRegistration(
			IpBlockEnforcementFilter filter
	) {
		FilterRegistrationBean<IpBlockEnforcementFilter> registration = new FilterRegistrationBean<>(filter);
		registration.setEnabled(false);
		return registration;
	}

	@Bean
	public TurnstileLoginFilter turnstileLoginFilter(TurnstileService turnstileService) {
		return new TurnstileLoginFilter(turnstileService);
	}

	@Bean
	public FilterRegistrationBean<TurnstileLoginFilter> turnstileLoginFilterRegistration(
			TurnstileLoginFilter filter
	) {
		FilterRegistrationBean<TurnstileLoginFilter> registration = new FilterRegistrationBean<>(filter);
		registration.setEnabled(false);
		return registration;
	}

}
