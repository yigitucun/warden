package com.yigitucun.warden.session.application;

import java.util.List;

import com.yigitucun.warden.session.domain.UserSession;

public record UserSessionPage(
		List<UserSession> items,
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
