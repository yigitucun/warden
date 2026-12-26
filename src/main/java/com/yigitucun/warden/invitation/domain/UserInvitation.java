package com.yigitucun.warden.invitation.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("user_invitations")
public record UserInvitation(
		@Id UUID id,
		UUID realmId,
		String email,
		String tokenHash,
		String clientId,
		UUID inviterUserId,
		String inviterName,
		Instant expiresAt,
		Instant acceptedAt,
		Instant revokedAt,
		Instant lastSentAt,
		Instant createdAt,
		Instant updatedAt,
		UUID organizationId,
		String connectionKey
) {

	@PersistenceCreator
	public UserInvitation {
	}

	public UserInvitation(
			UUID id,
			UUID realmId,
			String email,
			String tokenHash,
			String clientId,
			UUID inviterUserId,
			String inviterName,
			Instant expiresAt,
			Instant acceptedAt,
			Instant revokedAt,
			Instant lastSentAt,
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
				realmId,
				email,
				tokenHash,
				clientId,
				inviterUserId,
				inviterName,
				expiresAt,
				acceptedAt,
				revokedAt,
				lastSentAt,
				createdAt,
				updatedAt,
				null,
				null
		);
	}

	public static UserInvitation create(
			UUID realmId,
			String email,
			String tokenHash,
			String clientId,
			UUID inviterUserId,
			String inviterName,
			Instant expiresAt,
			Instant now
	) {
		return new UserInvitation(
				null,
				realmId,
				email,
				tokenHash,
				clientId,
				inviterUserId,
				inviterName,
				expiresAt,
				null,
				null,
				now,
				now,
				now,
				null,
				null
		);
	}

	public static UserInvitation createForOrganization(
			UUID realmId,
			UUID organizationId,
			String email,
			String tokenHash,
			String clientId,
			String connectionKey,
			UUID inviterUserId,
			String inviterName,
			Instant expiresAt,
			Instant now
	) {
		return new UserInvitation(
				null,
				realmId,
				email,
				tokenHash,
				clientId,
				inviterUserId,
				inviterName,
				expiresAt,
				null,
				null,
				now,
				now,
				now,
				organizationId,
				connectionKey
		);
	}

	public boolean isOrganizationInvitation() {
		return this.organizationId != null;
	}

	public boolean isAccepted() {
		return this.acceptedAt != null;
	}

	public boolean isRevoked() {
		return this.revokedAt != null;
	}

	public boolean isExpired(Instant now) {
		return this.expiresAt != null && !this.expiresAt.isAfter(now);
	}

	public boolean isPending(Instant now) {
		return !isAccepted() && !isRevoked() && !isExpired(now);
	}

	public InvitationStatus status(Instant now) {
		if (isAccepted()) {
			return InvitationStatus.ACCEPTED;
		}
		if (isRevoked()) {
			return InvitationStatus.REVOKED;
		}
		if (isExpired(now)) {
			return InvitationStatus.EXPIRED;
		}
		return InvitationStatus.PENDING;
	}

	@Override
	public String toString() {
		return "UserInvitation[id=" + id
				+ ", realmId=" + realmId
				+ ", organizationId=" + organizationId
				+ ", connectionKey=" + connectionKey
				+ ", email=" + email
				+ ", tokenHash=[REDACTED]"
				+ ", clientId=" + clientId
				+ ", inviterUserId=" + inviterUserId
				+ ", inviterName=" + inviterName
				+ ", expiresAt=" + expiresAt
				+ ", acceptedAt=" + acceptedAt
				+ ", revokedAt=" + revokedAt
				+ ", lastSentAt=" + lastSentAt
				+ ", createdAt=" + createdAt
				+ ", updatedAt=" + updatedAt
				+ "]";
	}

}
