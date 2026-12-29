package com.yigitucun.warden.permission.application;

import java.util.List;

public record PermissionSummaryPage(
		List<PermissionSummary> items,
		int page,
		int pageSize,
		long totalItems,
		int totalPages
) {

	public PermissionSummaryPage {
		items = items == null ? List.of() : List.copyOf(items);
	}

	public boolean hasPrevious() {
		return this.page > 0;
	}

	public boolean hasNext() {
		return this.page + 1 < this.totalPages;
	}

}
