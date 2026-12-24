package com.yigitucun.warden.client.application;

import java.util.List;

import com.yigitucun.warden.client.domain.OAuth2Client;

public record OAuth2ClientPage(
		List<OAuth2Client> items,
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
