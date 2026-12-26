package com.yigitucun.warden.invitation.application;

import java.util.List;
import java.util.UUID;

public record InvitationRequest(
		String email,
		List<UUID> roleIds,
		String connectionKey,
		List<UUID> orgRoleIds
) {

	public InvitationRequest {
		roleIds = roleIds == null ? List.of() : List.copyOf(roleIds);
		orgRoleIds = orgRoleIds == null ? List.of() : List.copyOf(orgRoleIds);
	}

	public InvitationRequest(String email, List<UUID> roleIds) {
		this(email, roleIds, null, List.of());
	}

}
