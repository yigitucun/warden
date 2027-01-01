package com.yigitucun.warden.accesscontrol.application;

import java.util.Collection;
import java.util.UUID;

import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;

/**
 * Outbound SPI port allowing waitlist approval to check invitation email readiness and issue an
 * invitation without coupling {@code accesscontrol} directly to {@code invitation}.
 */
public interface WaitlistInvitationPort {

	boolean isEmailDeliveryReady(UUID realmId);

	boolean isEmailProviderEnabled(UUID realmId);

	boolean isInvitationTemplateEnabled(UUID realmId);

	UUID issueInvitation(
			Realm realm,
			String email,
			Collection<UUID> roleIds,
			@Nullable String clientId,
			@Nullable UUID inviterUserId,
			@Nullable String inviterName,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			boolean recordAudit
	);

}
