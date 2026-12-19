package com.yigitucun.warden.token.application;

import com.yigitucun.warden.token.domain.UserActionToken;

public record IssuedActionToken(
		UserActionToken token,
		String rawToken
) {

	@Override
	public String toString() {
		return "IssuedActionToken[token=" + this.token + ", rawToken=[REDACTED]]";
	}

}
