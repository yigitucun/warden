package com.yigitucun.warden.organization.application;

import java.util.List;

public record OrganizationMemberPage(
		List<OrganizationMemberView> items,
		int page,
		int pageSize,
		long totalItems,
		int totalPages
) {

	public OrganizationMemberPage {
		items = items == null ? List.of() : List.copyOf(items);
	}

	public boolean hasPrevious() {
		return this.page > 0;
	}

	public boolean hasNext() {
		return this.page + 1 < this.totalPages;
	}

}
