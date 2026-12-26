package com.yigitucun.warden.invitation.domain;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record UserInvitationView(
		UUID id,
		UUID realmId,
		String email,
		String clientId,
		UUID inviterUserId,
		String inviterName,
		List<UUID> roleIds,
		List<String> roleNames,
		InvitationStatus status,
		Instant expiresAt,
		Instant acceptedAt,
		Instant revokedAt,
		Instant lastSentAt,
		Instant createdAt,
		Instant updatedAt
) {

	public UserInvitationView {
		roleIds = roleIds == null ? List.of() : List.copyOf(roleIds);
		roleNames = roleNames == null ? List.of() : List.copyOf(roleNames);
	}

	public static UserInvitationView from(
			UserInvitation invitation,
			List<UUID> roleIds,
			List<String> roleNames,
			Instant now
	) {
		return new UserInvitationView(
				invitation.id(),
				invitation.realmId(),
				invitation.email(),
				invitation.clientId(),
				invitation.inviterUserId(),
				invitation.inviterName(),
				roleIds,
				roleNames,
				invitation.status(now),
				invitation.expiresAt(),
				invitation.acceptedAt(),
				invitation.revokedAt(),
				invitation.lastSentAt(),
				invitation.createdAt(),
				invitation.updatedAt()
		);
	}

	public boolean canResendOrRevoke() {
		return this.status == InvitationStatus.PENDING || this.status == InvitationStatus.EXPIRED;
	}

	public String roleSummary() {
		if (this.roleNames.isEmpty()) {
			return "";
		}
		return String.join(", ", this.roleNames);
	}

}
