package com.yigitucun.warden.email.domain;

public record EmailTemplateVariable(
		String name,
		String descriptionKey,
		String sampleValue,
		boolean templateSpecific
) {
}
