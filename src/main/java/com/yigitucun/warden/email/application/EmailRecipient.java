package com.yigitucun.warden.email.application;

import com.yigitucun.warden.user.domain.User;

public record EmailRecipient(
		String email,
		String username,
		String firstName,
		String lastName
) {

	public static EmailRecipient fromUser(User user) {
		if (user == null) {
			return null;
		}
		return new EmailRecipient(user.email(), user.username(), user.firstName(), user.lastName());
	}

	public String fullName() {
		String first = this.firstName != null ? this.firstName.trim() : "";
		String last = this.lastName != null ? this.lastName.trim() : "";
		if (!first.isEmpty() && !last.isEmpty()) {
			return first + " " + last;
		}
		if (!first.isEmpty()) {
			return first;
		}
		if (!last.isEmpty()) {
			return last;
		}
		if (this.username != null && !this.username.isBlank()) {
			return this.username.trim();
		}
		return this.email != null ? this.email.trim() : "";
	}

}
