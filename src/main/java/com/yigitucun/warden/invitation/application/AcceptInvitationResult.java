package com.yigitucun.warden.invitation.application;

import com.yigitucun.warden.user.domain.User;

public record AcceptInvitationResult(
		User user,
		String redirectUrl
) {
}
