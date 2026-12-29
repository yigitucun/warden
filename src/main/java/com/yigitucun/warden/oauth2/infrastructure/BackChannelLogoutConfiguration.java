package com.yigitucun.warden.oauth2.infrastructure;

import com.yigitucun.warden.client.application.ClientBackChannelLogoutUriValidator;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutProperties;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutService;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(BackChannelLogoutProperties.class)
public class BackChannelLogoutConfiguration {

	@Bean
	public BackChannelLogoutHttpClient backChannelLogoutHttpClient(BackChannelLogoutProperties properties) {
		ClientBackChannelLogoutUriValidator runtimeValidator =
				new ClientBackChannelLogoutUriValidator(properties.isAllowInsecureTargets());
		return new BackChannelLogoutHttpClient(
				runtimeValidator,
				properties.connectTimeout(),
				properties.readTimeout()
		);
	}

	@Bean
	public BackChannelLogoutWorker backChannelLogoutWorker(
			BackChannelLogoutService deliveryService,
			BackChannelLogoutProperties properties
	) {
		return new BackChannelLogoutWorker(deliveryService, properties);
	}

}
