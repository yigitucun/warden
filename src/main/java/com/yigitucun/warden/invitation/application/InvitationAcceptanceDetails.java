package com.yigitucun.warden.invitation.application;

import com.yigitucun.warden.invitation.domain.UserInvitationView;

public record InvitationAcceptanceDetails(
		UserInvitationView invitation,
		String suggestedUsername,
		String clientName,
		String organizationPublicId,
		String organizationName,
		String organizationDisplayName,
		String organizationLogoUrl,
		boolean existingAccount,
		String authenticatedUsername
) {

	public InvitationAcceptanceDetails(
			UserInvitationView invitation,
			String suggestedUsername,
			String clientName
	) {
		this(invitation, suggestedUsername, clientName, null, null, null, null, false, null);
	}

	public boolean isOrganizationInvitation() {
		return this.organizationPublicId != null && !this.organizationPublicId.isBlank();
	}

	public boolean isAuthenticatedUserMatch() {
		return this.authenticatedUsername != null && !this.authenticatedUsername.isBlank();
	}

}
