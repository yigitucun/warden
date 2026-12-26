package com.yigitucun.warden.organization.application;

import java.util.List;

import com.yigitucun.warden.user.domain.User;

public record OrganizationMemberCandidateResult(List<User> items, boolean hasMore) {

	public OrganizationMemberCandidateResult {
		items = items == null ? List.of() : List.copyOf(items);
	}

}
