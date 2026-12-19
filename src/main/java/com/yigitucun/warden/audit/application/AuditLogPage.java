package com.yigitucun.warden.audit.application;

import java.util.List;

import com.yigitucun.warden.audit.domain.AuditLog;

public record AuditLogPage(
		List<AuditLog> items,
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
