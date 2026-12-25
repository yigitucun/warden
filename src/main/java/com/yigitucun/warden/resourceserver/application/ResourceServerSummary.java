package com.yigitucun.warden.resourceserver.application;

import com.yigitucun.warden.resourceserver.domain.ResourceServer;

public record ResourceServerSummary(
		ResourceServer resourceServer,
		long scopeCount
) {
}
