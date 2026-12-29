package com.yigitucun.warden.accesscontrol.domain;

import java.time.Instant;
import java.util.UUID;

public record WaitlistEntry(
		UUID id,
		UUID realmId,
		String email,
		String displayName,
		String note,
		WaitlistStatus status,
		UUID reviewedBy,
		String reviewedByName,
		Instant reviewedAt,
		UUID invitationId,
		Instant createdAt,
		Instant updatedAt
) {

	public static final int MAX_DISPLAY_NAME_LENGTH = 255;
	public static final int MAX_NOTE_LENGTH = 1000;

}
