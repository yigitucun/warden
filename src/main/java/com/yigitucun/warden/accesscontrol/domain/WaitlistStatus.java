package com.yigitucun.warden.accesscontrol.domain;

import java.util.Locale;

public enum WaitlistStatus {

	PENDING,
	APPROVED,
	INVITED,
	REJECTED;

	public static WaitlistStatus parse(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Waitlist status must not be blank");
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		for (WaitlistStatus status : values()) {
			if (status.name().equals(normalized)) {
				return status;
			}
		}
		throw new IllegalArgumentException("Invalid waitlist status: " + raw);
	}

	public boolean canApprove() {
		return this == PENDING || this == APPROVED;
	}

	public boolean canReject() {
		return this == PENDING || this == APPROVED;
	}

}
