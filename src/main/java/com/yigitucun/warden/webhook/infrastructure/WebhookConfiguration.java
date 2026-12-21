package com.yigitucun.warden.webhook.infrastructure;

import com.yigitucun.warden.webhook.application.WebhookDeliveryService;
import com.yigitucun.warden.webhook.application.WebhookProperties;
import com.yigitucun.warden.webhook.application.WebhookUrlValidator;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(WebhookProperties.class)
public class WebhookConfiguration {

	@Bean
	public WebhookUrlValidator webhookUrlValidator(WebhookProperties properties) {
		return new WebhookUrlValidator(properties.isAllowInsecureTargets());
	}

	@Bean
	public WebhookHttpClient webhookHttpClient(WebhookUrlValidator webhookUrlValidator) {
		return new WebhookHttpClient(webhookUrlValidator);
	}

	@Bean
	public WebhookDeliveryWorker webhookDeliveryWorker(
			WebhookDeliveryService deliveryService,
			WebhookProperties properties
	) {
		return new WebhookDeliveryWorker(deliveryService, properties);
	}

}
