package com.yigitucun.warden.email.application;

public record RenderedEmail(
		String subject,
		String plainTextBody,
		String htmlBody
) {
}
