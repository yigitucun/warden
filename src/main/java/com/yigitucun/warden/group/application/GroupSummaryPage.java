package com.yigitucun.warden.group.application;

import java.util.List;

public record GroupSummaryPage(
		List<GroupSummary> items,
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
