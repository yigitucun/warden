package com.yigitucun.warden.organization.application;

import java.util.List;

import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.domain.Organization;

public record OrganizationM2mView(
		Organization organization,
		List<OrganizationM2mClientItem> clients
) {

	public OrganizationM2mView {
		clients = clients == null ? List.of() : List.copyOf(clients);
	}

	public record OrganizationM2mClientItem(
			OAuth2Client client,
			boolean explicitGrant,
			boolean allowAnyOrgM2m,
			boolean effectiveAuthorized
	) {
	}

}
