package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationApplicationsView;
import com.yigitucun.warden.organization.application.OrganizationApplicationsView.OrganizationApplicationItem;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView.OrganizationIdpConnectionView;
import com.yigitucun.warden.organization.application.OrganizationGroupView;
import com.yigitucun.warden.organization.application.OrganizationM2mView;
import com.yigitucun.warden.organization.application.OrganizationM2mView.OrganizationM2mClientItem;
import com.yigitucun.warden.organization.application.OrganizationMemberPage;
import com.yigitucun.warden.organization.application.OrganizationMemberView;
import com.yigitucun.warden.organization.application.OrganizationPage;
import com.yigitucun.warden.organization.application.OrganizationRoleSummary;
import com.yigitucun.warden.organization.application.OrganizationSummary;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.user.domain.User;

public final class OrganizationApiDtos {

	private OrganizationApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationResponse(
			UUID id,
			String publicId,
			String name,
			String displayName,
			String logoUrl,
			String primaryColor,
			String pageBackgroundColor,
			String thirdPartyAccessPolicy,
			boolean perAppAccessEnabled,
			Instant createdAt,
			Instant updatedAt
	) {

		public static OrganizationResponse from(Organization org) {
			return new OrganizationResponse(
					org.id(),
					org.publicId(),
					org.name(),
					org.displayName(),
					org.logoUrl(),
					org.primaryColor(),
					org.pageBackgroundColor(),
					org.thirdPartyAccessPolicy().name(),
					org.perAppAccessEnabled(),
					org.createdAt(),
					org.updatedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationSummaryResponse(
			UUID id,
			String publicId,
			String name,
			String displayName,
			String logoUrl,
			String primaryColor,
			String pageBackgroundColor,
			String thirdPartyAccessPolicy,
			boolean perAppAccessEnabled,
			long memberCount,
			long groupCount,
			long roleCount,
			long domainCount,
			Instant createdAt,
			Instant updatedAt
	) {

		public static OrganizationSummaryResponse from(OrganizationSummary summary) {
			return new OrganizationSummaryResponse(
					summary.id(),
					summary.publicId(),
					summary.name(),
					summary.displayName(),
					summary.logoUrl(),
					summary.primaryColor(),
					summary.pageBackgroundColor(),
					summary.thirdPartyAccessPolicy().name(),
					summary.perAppAccessEnabled(),
					summary.memberCount(),
					summary.groupCount(),
					summary.roleCount(),
					summary.domainCount(),
					summary.createdAt(),
					summary.updatedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationDetailResponse(
			UUID id,
			String publicId,
			String name,
			String displayName,
			String logoUrl,
			String primaryColor,
			String pageBackgroundColor,
			String thirdPartyAccessPolicy,
			boolean perAppAccessEnabled,
			Map<String, String> metadata,
			Instant createdAt,
			Instant updatedAt
	) {

		public OrganizationDetailResponse {
			metadata = metadata == null ? Map.of() : Map.copyOf(metadata);
		}

		public static OrganizationDetailResponse from(Organization org, Map<String, String> metadata) {
			return new OrganizationDetailResponse(
					org.id(),
					org.publicId(),
					org.name(),
					org.displayName(),
					org.logoUrl(),
					org.primaryColor(),
					org.pageBackgroundColor(),
					org.thirdPartyAccessPolicy().name(),
					org.perAppAccessEnabled(),
					metadata,
					org.createdAt(),
					org.updatedAt()
			);
		}

	}

	public record OrganizationPageResponse(
			List<OrganizationSummaryResponse> items,
			int page,
			int pageSize,
			long totalItems,
			int totalPages
	) {

		public OrganizationPageResponse {
			items = items == null ? List.of() : List.copyOf(items);
		}

		public static OrganizationPageResponse from(OrganizationPage page) {
			return new OrganizationPageResponse(
					page.items().stream().map(OrganizationSummaryResponse::from).toList(),
					page.page(),
					page.pageSize(),
					page.totalItems(),
					page.totalPages()
			);
		}

	}

	public record CreateOrganizationRequest(
			String name,
			String displayName
	) {
	}

	public record PatchOrganizationRequest(
			String name,
			String displayName
	) {
	}

	public record PutOrganizationBrandingRequest(
			String logoUrl,
			String primaryColor,
			String pageBackgroundColor
	) {
	}

	public record PutMetadataEntryRequest(
			String value
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationRoleResponse(
			UUID id,
			String name,
			String description,
			Long memberCount,
			Long groupCount,
			Instant createdAt,
			Instant updatedAt
	) {

		public static OrganizationRoleResponse from(OrganizationRole role) {
			return new OrganizationRoleResponse(
					role.id(),
					role.name(),
					role.description(),
					null,
					null,
					role.createdAt(),
					role.updatedAt()
			);
		}

		public static OrganizationRoleResponse from(OrganizationRoleSummary summary) {
			OrganizationRole role = summary.role();
			return new OrganizationRoleResponse(
					role.id(),
					role.name(),
					role.description(),
					summary.memberCount(),
					summary.groupCount(),
					role.createdAt(),
					role.updatedAt()
			);
		}

	}

	public record CreateOrganizationRoleRequest(
			String name,
			String description
	) {
	}

	public record PatchOrganizationRoleRequest(
			String name,
			String description
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationMemberResponse(
			UUID userId,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			Instant joinedAt,
			List<OrganizationRoleRef> directRoles,
			List<OrganizationRoleRef> inheritedRoles,
			List<String> effectiveRoles
	) {

		public OrganizationMemberResponse {
			directRoles = directRoles == null ? List.of() : List.copyOf(directRoles);
			inheritedRoles = inheritedRoles == null ? List.of() : List.copyOf(inheritedRoles);
			effectiveRoles = effectiveRoles == null ? List.of() : List.copyOf(effectiveRoles);
		}

		public static OrganizationMemberResponse from(OrganizationMemberView view) {
			User user = view.user();
			return new OrganizationMemberResponse(
					user.id(),
					user.username(),
					user.email(),
					user.firstName(),
					user.lastName(),
					user.enabled(),
					view.joinedAt(),
					view.directRoles().stream().map(OrganizationRoleRef::from).toList(),
					view.inheritedRoles().stream().map(OrganizationRoleRef::from).toList(),
					view.effectiveRoleNames()
			);
		}

	}

	public record OrganizationRoleRef(
			UUID id,
			String name
	) {

		public static OrganizationRoleRef from(OrganizationRole role) {
			return new OrganizationRoleRef(role.id(), role.name());
		}

	}

	public record OrganizationMemberPageResponse(
			List<OrganizationMemberResponse> items,
			int page,
			int pageSize,
			long totalItems,
			int totalPages
	) {

		public OrganizationMemberPageResponse {
			items = items == null ? List.of() : List.copyOf(items);
		}

		public static OrganizationMemberPageResponse from(OrganizationMemberPage page) {
			return new OrganizationMemberPageResponse(
					page.items().stream().map(OrganizationMemberResponse::from).toList(),
					page.page(),
					page.pageSize(),
					page.totalItems(),
					page.totalPages()
			);
		}

	}

	public record AddOrganizationMemberRequest(
			UUID userId,
			List<UUID> roleIds
	) {
	}

	public record PutOrganizationRoleIdsRequest(
			List<UUID> roleIds
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationGroupResponse(
			UUID groupId,
			String name,
			String description,
			long memberCount,
			Instant linkedAt,
			List<OrganizationRoleRef> orgRoles
	) {

		public OrganizationGroupResponse {
			orgRoles = orgRoles == null ? List.of() : List.copyOf(orgRoles);
		}

		public static OrganizationGroupResponse from(OrganizationGroupView view) {
			return new OrganizationGroupResponse(
					view.group().id(),
					view.group().name(),
					view.group().description(),
					view.memberCount(),
					view.linkedAt(),
					view.orgRoles().stream().map(OrganizationRoleRef::from).toList()
			);
		}

	}

	public record LinkOrganizationGroupRequest(
			UUID groupId,
			List<UUID> roleIds
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationConnectionResponse(
			UUID id,
			String connectionType,
			UUID idpId,
			String connectionKey,
			boolean enabled,
			Instant createdAt,
			Instant updatedAt
	) {

		public static OrganizationConnectionResponse from(OrganizationConnection connection) {
			return new OrganizationConnectionResponse(
					connection.id(),
					connection.connectionType().name(),
					connection.idpId(),
					connection.connectionKey(),
					connection.enabled(),
					connection.createdAt(),
					connection.updatedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationIdpConnectionResponse(
			UUID connectionId,
			UUID idpId,
			String alias,
			String displayName,
			boolean realmEnabled,
			boolean enabled,
			boolean effectiveEnabled
	) {

		public static OrganizationIdpConnectionResponse from(OrganizationIdpConnectionView view) {
			return new OrganizationIdpConnectionResponse(
					view.connectionId(),
					view.identityProvider().id(),
					view.identityProvider().alias(),
					view.identityProvider().displayName(),
					view.realmEnabled(),
					view.enabled(),
					view.effectiveEnabled()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationConnectionsResponse(
			UUID passwordConnectionId,
			boolean passwordConfigured,
			boolean passwordEnabled,
			boolean passwordEffectiveEnabled,
			UUID passkeyConnectionId,
			boolean passkeyConfigured,
			boolean passkeyRealmEnabled,
			boolean passkeyEnabled,
			boolean passkeyEffectiveEnabled,
			List<OrganizationIdpConnectionResponse> identityProviders
	) {

		public OrganizationConnectionsResponse {
			identityProviders = identityProviders == null ? List.of() : List.copyOf(identityProviders);
		}

		public static OrganizationConnectionsResponse from(OrganizationConnectionsView view) {
			return new OrganizationConnectionsResponse(
					view.passwordConnectionId(),
					view.passwordConfigured(),
					view.passwordEnabled(),
					view.passwordEffectiveEnabled(),
					view.passkeyConnectionId(),
					view.passkeyConfigured(),
					view.passkeyRealmEnabled(),
					view.passkeyEnabled(),
					view.passkeyEffectiveEnabled(),
					view.identityProviders().stream().map(OrganizationIdpConnectionResponse::from).toList()
			);
		}

	}

	public record AddOrganizationConnectionRequest(
			ClientConnectionType connectionType,
			UUID idpId,
			Boolean enabled
	) {
	}

	public record PatchOrganizationConnectionRequest(
			Boolean enabled
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationApplicationResponse(
			UUID registeredClientId,
			String clientId,
			String clientName,
			boolean firstParty,
			boolean enabled,
			boolean allowed
	) {

		public static OrganizationApplicationResponse from(OrganizationApplicationItem item) {
			OAuth2Client client = item.client();
			return new OrganizationApplicationResponse(
					client.id(),
					client.clientId(),
					client.clientName(),
					client.firstParty(),
					client.enabled(),
					item.allowed()
			);
		}

	}

	public record OrganizationApplicationsResponse(
			String thirdPartyAccessPolicy,
			boolean perAppAccessEnabled,
			List<OrganizationApplicationResponse> assignedApplications
	) {

		public OrganizationApplicationsResponse {
			assignedApplications = assignedApplications == null ? List.of() : List.copyOf(assignedApplications);
		}

		public static OrganizationApplicationsResponse from(OrganizationApplicationsView view) {
			return new OrganizationApplicationsResponse(
					view.thirdPartyAccessPolicy().name(),
					view.perAppAccessEnabled(),
					view.assignedApplications().stream().map(OrganizationApplicationResponse::from).toList()
			);
		}

	}

	public record PutApplicationPolicyRequest(
			ThirdPartyAccessPolicy thirdPartyAccessPolicy,
			Boolean perAppAccessEnabled
	) {
	}

	public record AddOrganizationApplicationRequest(
			UUID registeredClientId,
			String clientId
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationM2mClientResponse(
			UUID registeredClientId,
			String clientId,
			String clientName,
			boolean enabled,
			boolean explicitGrant,
			boolean allowAnyOrgM2m,
			boolean effectiveAuthorized
	) {

		public static OrganizationM2mClientResponse from(OrganizationM2mClientItem item) {
			OAuth2Client client = item.client();
			return new OrganizationM2mClientResponse(
					client.id(),
					client.clientId(),
					client.clientName(),
					client.enabled(),
					item.explicitGrant(),
					item.allowAnyOrgM2m(),
					item.effectiveAuthorized()
			);
		}

	}

	public record OrganizationM2mResponse(
			List<OrganizationM2mClientResponse> clients
	) {

		public OrganizationM2mResponse {
			clients = clients == null ? List.of() : List.copyOf(clients);
		}

		public static OrganizationM2mResponse from(OrganizationM2mView view) {
			return new OrganizationM2mResponse(
					view.clients().stream().map(OrganizationM2mClientResponse::from).toList()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record AnyOrgM2mClientResponse(
			UUID registeredClientId,
			String clientId,
			String clientName,
			boolean enabled,
			boolean allowAnyOrgM2m
	) {

		public static AnyOrgM2mClientResponse from(OAuth2Client client) {
			return new AnyOrgM2mClientResponse(
					client.id(),
					client.clientId(),
					client.clientName(),
					client.enabled(),
					client.allowAnyOrgM2m()
			);
		}

	}

	public record PutAnyOrgM2mRequest(
			Boolean allowAnyOrgM2m
	) {
	}

}
