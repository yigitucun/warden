package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.invitation.application.InvitationPage;
import com.yigitucun.warden.invitation.domain.InvitationStatus;
import com.yigitucun.warden.invitation.domain.UserInvitationView;

public final class OrganizationInvitationApiDtos {

	private OrganizationInvitationApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationInvitationResponse(
			UUID id,
			UUID realmId,
			UUID organizationId,
			String email,
			String clientId,
			String connectionKey,
			UUID inviterUserId,
			String inviterName,
			List<UUID> orgRoleIds,
			List<String> orgRoleNames,
			InvitationStatus status,
			Instant expiresAt,
			Instant acceptedAt,
			Instant revokedAt,
			Instant lastSentAt,
			Instant createdAt,
			Instant updatedAt
	) {

		public OrganizationInvitationResponse {
			orgRoleIds = orgRoleIds == null ? List.of() : List.copyOf(orgRoleIds);
			orgRoleNames = orgRoleNames == null ? List.of() : List.copyOf(orgRoleNames);
		}

		public static OrganizationInvitationResponse from(UserInvitationView view) {
			return new OrganizationInvitationResponse(
					view.id(),
					view.realmId(),
					view.organizationId(),
					view.email(),
					view.clientId(),
					view.connectionKey(),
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

	public record OrganizationInvitationPageResponse(
			List<OrganizationInvitationResponse> items,
			int page,
			int pageSize,
			long totalItems,
			int totalPages
	) {

		public OrganizationInvitationPageResponse {
			items = items == null ? List.of() : List.copyOf(items);
		}

		public static OrganizationInvitationPageResponse from(InvitationPage page) {
			return new OrganizationInvitationPageResponse(
					page.items().stream().map(OrganizationInvitationResponse::from).toList(),
					page.page(),
					page.pageSize(),
					page.totalItems(),
					page.totalPages()
			);
		}

	}

	public record CreateOrganizationInvitationRequest(
			String email,
			List<UUID> orgRoleIds,
			String clientId,
			String connectionKey
	) {
	}

}
