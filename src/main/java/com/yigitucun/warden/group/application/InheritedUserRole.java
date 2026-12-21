package com.yigitucun.warden.group.application;

import java.util.List;

import com.yigitucun.warden.role.domain.Role;

public record InheritedUserRole(
		Role role,
		List<String> sourceGroupNames
) {

	public InheritedUserRole {
		sourceGroupNames = sourceGroupNames == null ? List.of() : List.copyOf(sourceGroupNames);
	}

}
