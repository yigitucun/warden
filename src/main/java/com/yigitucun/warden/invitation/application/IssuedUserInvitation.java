package com.yigitucun.warden.invitation.application;

import com.yigitucun.warden.invitation.domain.UserInvitationView;

public record IssuedUserInvitation(
		UserInvitationView invitation,
		String rawToken
) {

	@Override
	public String toString() {
		return "IssuedUserInvitation[invitation=" + invitation + ", rawToken=[REDACTED]]";
	}

}
