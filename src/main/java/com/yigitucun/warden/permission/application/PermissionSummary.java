package com.yigitucun.warden.permission.application;

import com.yigitucun.warden.permission.domain.Permission;

public record PermissionSummary(
		Permission permission,
		long roleCount
) {
}
