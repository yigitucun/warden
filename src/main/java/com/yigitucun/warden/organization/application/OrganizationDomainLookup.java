package com.yigitucun.warden.organization.application;

import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.organization.domain.Organization;

/**
 * Shared public contract for email-domain organization discovery.
 * Implementations must only return an organization when the domain is both
 * {@code VERIFIED} and has {@code discovery_enabled = true}.
 */
public interface OrganizationDomainLookup {

	Optional<Organization> discoverByEmail(UUID realmId, String email);

}
