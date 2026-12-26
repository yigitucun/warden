package com.yigitucun.warden.organization.application;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.realm.domain.Realm;

/**
 * Shared public contract for organization lookup, membership/role evaluation,
 * connection intersection, and application/M2M access checks.
 */
public interface OrganizationLookup {

	Optional<Organization> findById(UUID realmId, UUID orgId);

	Organization getById(UUID realmId, UUID orgId);

	Optional<Organization> findByIdentifier(UUID realmId, String identifier);

	boolean isDirectMember(UUID realmId, UUID orgId, UUID userId);

	boolean isEffectiveMember(UUID realmId, UUID orgId, UUID userId);

	List<String> findEffectiveOrgRoleNames(UUID realmId, UUID orgId, UUID userId);

	boolean isApplicationAllowed(UUID realmId, UUID orgId, OAuth2Client client);

	boolean isM2mClientAuthorized(UUID realmId, UUID orgId, OAuth2Client client);

	EffectiveClientConnections intersectOrganizationConnections(
			Realm realm,
			UUID orgId,
			EffectiveClientConnections baseConnections
	);

	boolean isConnectionEnabledForOrganization(UUID realmId, UUID orgId, String connectionKey);

	List<OrganizationConnection> findEnabledConnections(UUID realmId, UUID orgId);

	List<OrganizationRole> validateOrgRolesInOrganization(UUID realmId, UUID orgId, Collection<UUID> roleIds);

	void ensureMemberWithOrgRoles(UUID realmId, UUID orgId, UUID userId, Collection<UUID> orgRoleIds);

}
