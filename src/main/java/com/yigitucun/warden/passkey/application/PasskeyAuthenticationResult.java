package com.yigitucun.warden.passkey.application;

import com.yigitucun.warden.passkey.domain.UserPasskey;
import com.yigitucun.warden.user.domain.User;

public record PasskeyAuthenticationResult(
		User user,
		UserPasskey passkey,
		boolean uvVerified
) {
}
