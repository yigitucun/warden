package com.yigitucun.warden.security.domain;

public enum MfaCompletionMethod {
	TOTP,
	EMAIL,
	WEBAUTHN,
	WEBAUTHN_UV,
	RECOVERY_CODE
}
