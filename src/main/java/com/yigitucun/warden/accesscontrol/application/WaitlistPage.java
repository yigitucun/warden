package com.yigitucun.warden.accesscontrol.application;

import java.util.List;

import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry;

public record WaitlistPage(
		List<WaitlistEntry> items,
		int page,
		int pageSize,
		long totalItems,
		int totalPages
) {

	public WaitlistPage {
		items = items == null ? List.of() : List.copyOf(items);
	}

	public boolean hasPrevious() {
		return this.page > 0;
	}

	public boolean hasNext() {
		return this.page + 1 < this.totalPages;
	}

}
