package com.yigitucun.warden.organization.application;

import java.util.List;

public record OrganizationPage(
		List<OrganizationSummary> items,
		int page,
		int pageSize,
		long totalItems,
		int totalPages
) {

	public OrganizationPage {
		items = items == null ? List.of() : List.copyOf(items);
	}

	public boolean hasPrevious() {
		return this.page > 0;
	}

	public boolean hasNext() {
		return this.page + 1 < this.totalPages;
	}

}
