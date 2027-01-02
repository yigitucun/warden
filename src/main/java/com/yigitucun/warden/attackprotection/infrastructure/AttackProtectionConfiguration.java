package com.yigitucun.warden.attackprotection.infrastructure;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.filter.IpBlockEnforcementFilter;
import com.yigitucun.warden.attackprotection.filter.TurnstileLoginFilter;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.web.SecurityErrorResponseWriter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(AttackProtectionRuntimeHints.class)
@Configuration(proxyBeanMethods = false)
public class AttackProtectionConfiguration {

	@Bean
	public IpBlockEnforcementFilter ipBlockEnforcementFilter(
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			RealmService realmService,
			OAuth2ClientService oauth2ClientService,
			SecurityErrorResponseWriter errorResponseWriter
	) {
		return new IpBlockEnforcementFilter(
				policyService,
				securityEventRecorder,
				realmService,
				oauth2ClientService,
				errorResponseWriter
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
	public TurnstileLoginFilter turnstileLoginFilter(
			TurnstileService turnstileService,
			OAuth2ClientService oauth2ClientService
	) {
		return new TurnstileLoginFilter(turnstileService, oauth2ClientService);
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
