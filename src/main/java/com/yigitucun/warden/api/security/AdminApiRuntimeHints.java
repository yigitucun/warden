package com.yigitucun.warden.api.security;

import com.yigitucun.warden.api.web.dto.AccessControlApiDtos;
import com.yigitucun.warden.api.web.dto.ClientApiDtos;
import com.yigitucun.warden.api.web.dto.DelegatedAdminApiDtos;
import com.yigitucun.warden.api.web.dto.KeyApiDtos;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos;
import com.yigitucun.warden.api.web.dto.OrganizationDomainApiDtos;
import com.yigitucun.warden.api.web.dto.OrganizationInvitationApiDtos;
import com.yigitucun.warden.api.web.dto.PermissionApiDtos;
import com.yigitucun.warden.api.web.dto.RealmApiDtos;
import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos;
import com.yigitucun.warden.api.web.dto.ScimTokenApiDtos;
import com.yigitucun.warden.api.web.dto.UserApiDtos;
import com.yigitucun.warden.api.web.dto.UserInvitationApiDtos;
import org.springframework.aot.hint.BindingReflectionHintsRegistrar;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class AdminApiRuntimeHints implements RuntimeHintsRegistrar {

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		new BindingReflectionHintsRegistrar().registerReflectionHints(
				hints.reflection(),
				RealmResourceApiDtos.BrandingResponse.class,
				RealmResourceApiDtos.PutBrandingRequest.class,
				RealmResourceApiDtos.BrandingMetadataResponse.class,
				RealmResourceApiDtos.BrandingPresetResponse.class,
				RealmResourceApiDtos.BrandingFontResponse.class,
				RealmApiDtos.RealmResponse.class,
				RealmApiDtos.SecurityPolicyPatch.class,
				RealmApiDtos.SelfServicePatch.class,
				ResourceServerApiDtos.ResourceServerResponse.class,
				ResourceServerApiDtos.ResourceServerScopeResponse.class,
				ResourceServerApiDtos.CreateResourceServerRequest.class,
				ResourceServerApiDtos.CreateResourceServerScopeRequest.class,
				ResourceServerApiDtos.PatchResourceServerRequest.class,
				ResourceServerApiDtos.ClientApiAccessResponse.class,
				ResourceServerApiDtos.ClientApiAccessChannelResponse.class,
				ResourceServerApiDtos.UpdateClientApiAccessRequest.class,
				ClientApiDtos.ClientResponse.class,
				ClientApiDtos.ClientCreatedResponse.class,
				ClientApiDtos.ClientSecretRotationResponse.class,
				ClientApiDtos.CreateClientRequest.class,
				ClientApiDtos.PatchClientRequest.class,
				ClientApiDtos.ClientConnectionChannelResponse.class,
				ClientApiDtos.ClientIdentityProviderConnectionResponse.class,
				ClientApiDtos.ClientConnectionsResponse.class,
				ClientApiDtos.ClientIdentityProviderConnectionInput.class,
				ClientApiDtos.UpdateClientConnectionsRequest.class,
				ClientApiDtos.ClaimTemplateDto.class,
				KeyApiDtos.RotateKeyRequest.class,
				KeyApiDtos.KeyResponse.class,
				RealmIntegrationApiDtos.SmtpSettingsResponse.class,
				RealmIntegrationApiDtos.PutSmtpSettingsRequest.class,
				UserInvitationApiDtos.InvitationResponse.class,
				UserInvitationApiDtos.InvitationPageResponse.class,
				UserInvitationApiDtos.CreateInvitationRequest.class,
				AccessControlApiDtos.WaitlistEntryResponse.class,
				AccessControlApiDtos.WaitlistPageResponse.class,
				AccessControlApiDtos.ApproveWaitlistRequest.class,
				AccessControlApiDtos.AccessRuleResponse.class,
				AccessControlApiDtos.CreateAccessRuleRequest.class,
				AccessControlApiDtos.SignupProtectionResponse.class,
				AccessControlApiDtos.UpdateSignupProtectionRequest.class,
				OrganizationApiDtos.OrganizationResponse.class,
				OrganizationApiDtos.OrganizationSummaryResponse.class,
				OrganizationApiDtos.OrganizationDetailResponse.class,
				OrganizationApiDtos.OrganizationPageResponse.class,
				OrganizationApiDtos.CreateOrganizationRequest.class,
				OrganizationApiDtos.PatchOrganizationRequest.class,
				OrganizationApiDtos.PutOrganizationBrandingRequest.class,
				OrganizationApiDtos.PutMetadataEntryRequest.class,
				OrganizationApiDtos.OrganizationRoleResponse.class,
				OrganizationApiDtos.CreateOrganizationRoleRequest.class,
				OrganizationApiDtos.PatchOrganizationRoleRequest.class,
				OrganizationApiDtos.OrganizationMemberResponse.class,
				OrganizationApiDtos.OrganizationRoleRef.class,
				OrganizationApiDtos.OrganizationMemberPageResponse.class,
				OrganizationApiDtos.AddOrganizationMemberRequest.class,
				OrganizationApiDtos.PutOrganizationRoleIdsRequest.class,
				OrganizationApiDtos.OrganizationGroupResponse.class,
				OrganizationApiDtos.LinkOrganizationGroupRequest.class,
				OrganizationApiDtos.OrganizationConnectionResponse.class,
				OrganizationApiDtos.OrganizationIdpConnectionResponse.class,
				OrganizationApiDtos.OrganizationConnectionsResponse.class,
				OrganizationApiDtos.AddOrganizationConnectionRequest.class,
				OrganizationApiDtos.PatchOrganizationConnectionRequest.class,
				OrganizationApiDtos.OrganizationApplicationResponse.class,
				OrganizationApiDtos.OrganizationApplicationsResponse.class,
				OrganizationApiDtos.PutApplicationPolicyRequest.class,
				OrganizationApiDtos.AddOrganizationApplicationRequest.class,
				OrganizationApiDtos.OrganizationM2mClientResponse.class,
				OrganizationApiDtos.OrganizationM2mResponse.class,
				OrganizationApiDtos.AnyOrgM2mClientResponse.class,
				OrganizationApiDtos.PutAnyOrgM2mRequest.class,
				OrganizationDomainApiDtos.OrganizationDomainResponse.class,
				OrganizationDomainApiDtos.CreateOrganizationDomainRequest.class,
				OrganizationDomainApiDtos.UpdateOrganizationDomainRequest.class,
				OrganizationInvitationApiDtos.OrganizationInvitationResponse.class,
				OrganizationInvitationApiDtos.OrganizationInvitationPageResponse.class,
				OrganizationInvitationApiDtos.CreateOrganizationInvitationRequest.class,
				PermissionApiDtos.PermissionResponse.class,
				PermissionApiDtos.CreatePermissionRequest.class,
				PermissionApiDtos.UpdatePermissionRequest.class,
				PermissionApiDtos.AssignPermissionsRequest.class,
				DelegatedAdminApiDtos.DelegatedAdminResponse.class,
				DelegatedAdminApiDtos.GrantDelegatedAdminRequest.class,
				DelegatedAdminApiDtos.UpdateDelegatedAdminRequest.class,
				UserApiDtos.LinkedIdentityResponse.class,
				UserApiDtos.BulkUserImportResponse.class,
				UserApiDtos.BulkUserImportErrorResponse.class,
				ScimTokenApiDtos.CreateScimTokenRequest.class,
				ScimTokenApiDtos.ScimTokenResponse.class,
				ScimTokenApiDtos.ScimTokenCreatedResponse.class
		);
	}

}
