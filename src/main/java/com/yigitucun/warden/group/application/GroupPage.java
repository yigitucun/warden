package com.yigitucun.warden.group.application;

import java.util.List;

import com.yigitucun.warden.group.domain.Group;

public record GroupPage(
		List<Group> items,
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
