package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

public final class OrganizationGrantContext {

	private static final ThreadLocal<ResolvedOrganizationGrant> CURRENT = new ThreadLocal<>();

	private OrganizationGrantContext() {
	}

	public static void set(ResolvedOrganizationGrant grant) {
		CURRENT.set(grant);
	}

	public static @Nullable ResolvedOrganizationGrant current() {
		return CURRENT.get();
	}

	public static void clear() {
		CURRENT.remove();
	}

	public record ResolvedOrganizationGrant(
			UUID orgId,
			String orgPublicId,
			String orgName,
			List<String> orgRoles
	) {

		public ResolvedOrganizationGrant {
			orgRoles = orgRoles == null ? List.of() : List.copyOf(orgRoles);
		}

	}

}
