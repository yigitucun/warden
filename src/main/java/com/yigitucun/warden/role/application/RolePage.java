package com.yigitucun.warden.role.application;

import java.util.List;

import com.yigitucun.warden.role.domain.Role;

public record RolePage(
		List<Role> items,
		int page,
		int pageSize,
		long totalItems,
		int totalPages
) {

	public boolean hasPrevious() {
		return this.page > 0;
	}

	public boolean hasNext() {
		return this.page + 1 < this.totalPages;
	}

}
