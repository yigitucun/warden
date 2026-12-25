package com.yigitucun.warden.attackprotection.application;

import java.util.List;

import com.yigitucun.warden.attackprotection.domain.SecurityAlert;

public record SecurityAlertPage(
		List<SecurityAlert> items,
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
