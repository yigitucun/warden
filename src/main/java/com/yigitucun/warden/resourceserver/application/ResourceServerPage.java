package com.yigitucun.warden.resourceserver.application;

import java.util.List;

public record ResourceServerPage(
		List<ResourceServerSummary> items,
		int page,
		int pageSize,
		long totalItems,
		int totalPages,
		boolean hasPrevious,
		boolean hasNext
) {

	public ResourceServerPage {
		items = items == null ? List.of() : List.copyOf(items);
	}

}
