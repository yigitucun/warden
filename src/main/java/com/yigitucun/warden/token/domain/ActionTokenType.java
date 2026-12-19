package com.yigitucun.warden.token.domain;

import java.time.Duration;

public enum ActionTokenType {

	EMAIL_VERIFICATION(Duration.ofHours(24)),
	PASSWORD_RESET(Duration.ofMinutes(30));

	private final Duration ttl;

	ActionTokenType(Duration ttl) {
		this.ttl = ttl;
	}

	public Duration ttl() {
		return this.ttl;
	}

}
