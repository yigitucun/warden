package com.yigitucun.warden.organization.application;

import java.util.List;

import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;

public record OrganizationApplicationsView(
		Organization organization,
		ThirdPartyAccessPolicy thirdPartyAccessPolicy,
		boolean perAppAccessEnabled,
		List<OrganizationApplicationItem> assignedApplications,
		List<OAuth2Client> availableApplications
) {

	public OrganizationApplicationsView {
		thirdPartyAccessPolicy = thirdPartyAccessPolicy == null
				? ThirdPartyAccessPolicy.BLOCK
				: thirdPartyAccessPolicy;
		assignedApplications = assignedApplications == null ? List.of() : List.copyOf(assignedApplications);
		availableApplications = availableApplications == null ? List.of() : List.copyOf(availableApplications);
	}

	public record OrganizationApplicationItem(
			OAuth2Client client,
			boolean allowed
	) {
	}

}
