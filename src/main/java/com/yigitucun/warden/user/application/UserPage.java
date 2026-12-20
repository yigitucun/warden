package com.yigitucun.warden.user.application;

import java.util.List;

import com.yigitucun.warden.user.domain.User;

public record UserPage(
		List<User> items,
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
