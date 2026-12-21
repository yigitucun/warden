package com.yigitucun.warden.webhook.application;

public class WebhookNotFoundException extends RuntimeException {

	public WebhookNotFoundException(String message) {
		super(message);
	}

}
