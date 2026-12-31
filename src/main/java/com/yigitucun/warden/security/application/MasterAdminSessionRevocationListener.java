package com.yigitucun.warden.security.application;

import java.util.UUID;

import com.yigitucun.warden.role.application.MasterAdminRoleRevokedEvent;
import com.yigitucun.warden.session.application.UserSessionService;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Revokes active HTTP sessions and OAuth2 authorizations and clears local Super Admin cache entries
 * whenever the {@code ADMIN} role in the {@code master} realm is removed from a user (directly or via groups).
 */
@Component
public class MasterAdminSessionRevocationListener {

	private final UserSessionService userSessionService;
	private final AdminAccessService adminAccessService;

	public MasterAdminSessionRevocationListener(
			UserSessionService userSessionService,
			AdminAccessService adminAccessService
	) {
		this.userSessionService = userSessionService;
		this.adminAccessService = adminAccessService;
	}

	@EventListener
	public void onMasterAdminRoleRevoked(MasterAdminRoleRevokedEvent event) {
		for (UUID userId : event.userIds()) {
			this.adminAccessService.evictSuperAdminCacheForUser(userId);
			this.userSessionService.revokeAllUserSessions(event.realmId(), userId);
		}
	}

}
