package com.yigitucun.warden.invitation.application;

import com.yigitucun.warden.invitation.domain.UserInvitationView;

public record InvitationAcceptanceDetails(
		UserInvitationView invitation,
		String suggestedUsername,
		String clientName
) {
}
