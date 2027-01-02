package com.yigitucun.warden.webhook.domain;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.yigitucun.warden.audit.domain.AuditAction;

/**
 * Curated allowlist of outbound webhook event types derived from {@link AuditAction}.
 * Meta-events for webhook management ({@code WEBHOOK_*}) and noisy/internal actions
 * are intentionally excluded to avoid self-enqueued loops and sensitive metadata leaks.
 */
public final class WebhookEventCatalog {

	public static final String WILDCARD = "*";
	public static final String PING_EVENT_TYPE = "webhook.ping";

	private static final List<String> ALLOWED_EVENTS_LIST = List.of(
			// Authentication & MFA
			AuditAction.LOGIN_SUCCESS.name(),
			AuditAction.LOGIN_FAILURE.name(),
			AuditAction.LOGIN_LOCKED.name(),
			AuditAction.FEDERATED_LOGIN_SUCCESS.name(),
			AuditAction.FEDERATED_LOGIN_FAILURE.name(),
			AuditAction.MFA_ENABLED.name(),
			AuditAction.MFA_DISABLED.name(),
			AuditAction.MFA_RESET_BY_ADMIN.name(),
			AuditAction.USER_SESSIONS_REVOKED.name(),
			// User lifecycle
			AuditAction.USER_CREATED.name(),
			AuditAction.USER_UPDATED.name(),
			AuditAction.USER_ENABLED.name(),
			AuditAction.USER_DISABLED.name(),
			AuditAction.USER_UNLOCKED.name(),
			AuditAction.USER_DELETED.name(),
			AuditAction.USER_REGISTERED.name(),
			AuditAction.EMAIL_VERIFIED.name(),
			AuditAction.USER_PROFILE_UPDATED.name(),
			AuditAction.USER_PASSWORD_RESET.name(),
			AuditAction.USER_PASSWORD_CHANGED.name(),
			AuditAction.PASSWORD_RESET_COMPLETED.name(),
			// Roles & Groups
			AuditAction.ROLE_CREATED.name(),
			AuditAction.ROLE_UPDATED.name(),
			AuditAction.ROLE_DELETED.name(),
			AuditAction.USER_ROLE_ASSIGNED.name(),
			AuditAction.USER_ROLE_REVOKED.name(),
			AuditAction.GROUP_CREATED.name(),
			AuditAction.GROUP_UPDATED.name(),
			AuditAction.GROUP_DELETED.name(),
			AuditAction.GROUP_MEMBER_ADDED.name(),
			AuditAction.GROUP_MEMBER_REMOVED.name(),
			AuditAction.GROUP_ROLE_ASSIGNED.name(),
			AuditAction.GROUP_ROLE_REVOKED.name(),
			// Clients, OAuth2 & Consent
			AuditAction.CLIENT_CREATED.name(),
			AuditAction.CLIENT_UPDATED.name(),
			AuditAction.CLIENT_ENABLED.name(),
			AuditAction.CLIENT_DISABLED.name(),
			AuditAction.CLIENT_DELETED.name(),
			AuditAction.CLIENT_SECRET_CREATED.name(),
			AuditAction.CLIENT_SECRET_ROTATED.name(),
			AuditAction.CLIENT_SECRET_REVOKED.name(),
			AuditAction.CLIENT_CREDENTIAL_ADDED.name(),
			AuditAction.CLIENT_CREDENTIAL_REVOKED.name(),
			AuditAction.RESOURCE_SERVER_CREATED.name(),
			AuditAction.RESOURCE_SERVER_UPDATED.name(),
			AuditAction.RESOURCE_SERVER_DELETED.name(),
			AuditAction.RESOURCE_SERVER_SCOPE_ADDED.name(),
			AuditAction.RESOURCE_SERVER_SCOPE_REMOVED.name(),
			AuditAction.CLIENT_API_ACCESS_UPDATED.name(),
			AuditAction.CLIENT_CONNECTIONS_UPDATED.name(),
			AuditAction.OAUTH2_CONSENT_REVOKED.name(),
			AuditAction.DEVICE_AUTHORIZATION_APPROVED.name(),
			AuditAction.DEVICE_AUTHORIZATION_DENIED.name(),
			// Realm
			AuditAction.REALM_UPDATED.name(),
			AuditAction.REALM_ENABLED.name(),
			AuditAction.REALM_DISABLED.name(),
			AuditAction.REALM_IMPORTED.name(),
			AuditAction.REALM_EXPORTED.name()
	);

	private static final Set<String> ALLOWED_EVENTS_SET =
			Collections.unmodifiableSet(new LinkedHashSet<>(ALLOWED_EVENTS_LIST));

	private WebhookEventCatalog() {
	}

	public static List<String> allowedEventTypes() {
		return ALLOWED_EVENTS_LIST;
	}

	public static boolean isOutboundAllowed(String eventType) {
		return eventType != null && ALLOWED_EVENTS_SET.contains(eventType);
	}

	public static boolean isValidSubscription(String eventType) {
		return WILDCARD.equals(eventType) || isOutboundAllowed(eventType);
	}

}
