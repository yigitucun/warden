package com.yigitucun.warden.oauth2.application;

import com.yigitucun.warden.session.application.UserSessionsRevokedEvent;
import org.jspecify.annotations.Nullable;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Synchronously enqueues OIDC Back-Channel Logout notifications and revokes OAuth2 authorizations
 * inside the caller's session-revocation transaction.
 */
@Component
public class OAuth2SessionRevocationListener {

	private final OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService;
	private final @Nullable BackChannelLogoutService backChannelLogoutService;

	public OAuth2SessionRevocationListener(
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService,
			@Nullable BackChannelLogoutService backChannelLogoutService
	) {
		this.oauth2AuthorizationCleanupService = oauth2AuthorizationCleanupService;
		this.backChannelLogoutService = backChannelLogoutService;
	}

	@EventListener
	public void onUserSessionsRevoked(UserSessionsRevokedEvent event) {
		if (event == null) {
			return;
		}
		switch (event.scope()) {
			case SINGLE_SESSION -> {
				if (this.backChannelLogoutService != null && !event.oidcSids().isEmpty()) {
					this.backChannelLogoutService.enqueueForSession(
							event.realmId(),
							event.userId(),
							event.username(),
							event.oidcSids().getFirst()
					);
				}
				if (!event.oidcSids().isEmpty()) {
					this.oauth2AuthorizationCleanupService.revokeForSessions(event.realmId(), event.oidcSids());
				}
			}
			case MULTIPLE_SESSIONS -> {
				if (this.backChannelLogoutService != null && !event.oidcSids().isEmpty()) {
					this.backChannelLogoutService.enqueueForSessions(
							event.realmId(),
							event.userId(),
							event.username(),
							event.oidcSids()
					);
				}
				if (!event.oidcSids().isEmpty()) {
					this.oauth2AuthorizationCleanupService.revokeForSessions(event.realmId(), event.oidcSids());
				}
			}
			case ALL_USER_SESSIONS -> {
				if (this.backChannelLogoutService != null) {
					this.backChannelLogoutService.enqueueForUser(
							event.realmId(),
							event.userId(),
							event.username(),
							event.oidcSids()
					);
				}
				this.oauth2AuthorizationCleanupService.revokeAllForUser(event.realmId(), event.username());
			}
		}
	}

}
