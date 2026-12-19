package com.yigitucun.warden.idp.application;

public record ExternalUserProfile(
		String externalUserId,
		String email,
		boolean emailVerified,
		String firstName,
		String lastName,
		String preferredUsername
) {
}
