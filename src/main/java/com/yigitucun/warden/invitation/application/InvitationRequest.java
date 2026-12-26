package com.yigitucun.warden.invitation.application;

import java.util.List;
import java.util.UUID;

public record InvitationRequest(
		String email,
		List<UUID> roleIds
) {

	public InvitationRequest {
		roleIds = roleIds == null ? List.of() : List.copyOf(roleIds);
	}

}
