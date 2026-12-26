package com.yigitucun.warden.invitation.application;

import java.util.List;

import com.yigitucun.warden.invitation.domain.UserInvitationView;

public record InvitationPage(
		List<UserInvitationView> items,
		int page,
		int pageSize,
		long totalItems,
		int totalPages
) {

	public InvitationPage {
		items = items == null ? List.of() : List.copyOf(items);
	}

	public boolean hasPrevious() {
		return this.page > 0;
	}

	public boolean hasNext() {
		return this.page + 1 < this.totalPages;
	}

}
