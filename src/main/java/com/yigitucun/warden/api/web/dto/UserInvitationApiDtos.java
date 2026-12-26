package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.invitation.application.InvitationPage;
import com.yigitucun.warden.invitation.domain.InvitationStatus;
import com.yigitucun.warden.invitation.domain.UserInvitationView;

public final class UserInvitationApiDtos {

	private UserInvitationApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record InvitationResponse(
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

		public InvitationResponse {
			roleIds = roleIds == null ? List.of() : List.copyOf(roleIds);
			roleNames = roleNames == null ? List.of() : List.copyOf(roleNames);
		}

		public static InvitationResponse from(UserInvitationView view) {
			return new InvitationResponse(
					view.id(),
					view.realmId(),
					view.email(),
					view.clientId(),
					view.inviterUserId(),
					view.inviterName(),
					view.roleIds(),
					view.roleNames(),
					view.status(),
					view.expiresAt(),
					view.acceptedAt(),
					view.revokedAt(),
					view.lastSentAt(),
					view.createdAt(),
					view.updatedAt()
			);
		}

	}

	public record InvitationPageResponse(
			List<InvitationResponse> items,
			int page,
			int pageSize,
			long totalItems,
			int totalPages
	) {

		public InvitationPageResponse {
			items = items == null ? List.of() : List.copyOf(items);
		}

		public static InvitationPageResponse from(InvitationPage page) {
			return new InvitationPageResponse(
					page.items().stream().map(InvitationResponse::from).toList(),
					page.page(),
					page.pageSize(),
					page.totalItems(),
					page.totalPages()
			);
		}

	}

	public record CreateInvitationRequest(
			String email,
			List<UUID> roleIds,
			String clientId
	) {
	}

}
