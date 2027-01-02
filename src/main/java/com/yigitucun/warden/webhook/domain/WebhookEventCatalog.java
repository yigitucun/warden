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

	public record EventCategory(String key, List<String> eventTypes) {
	}

	private static final List<EventCategory> EVENT_CATEGORIES = List.of(
			new EventCategory("authentication", List.of(
					AuditAction.LOGIN_SUCCESS.name(),
					AuditAction.LOGIN_FAILURE.name(),
					AuditAction.LOGIN_LOCKED.name(),
					AuditAction.FEDERATED_LOGIN_SUCCESS.name(),
					AuditAction.FEDERATED_LOGIN_FAILURE.name(),
					AuditAction.PASSKEY_LOGIN_SUCCESS.name(),
					AuditAction.PASSKEY_LOGIN_FAILED.name(),
					AuditAction.PASSWORDLESS_LOGIN_SUCCESS.name(),
					AuditAction.PASSWORDLESS_LOGIN_FAILED.name(),
					AuditAction.VERIFICATION_CODE_FAILED.name(),
					AuditAction.SESSION_REVOKED.name(),
					AuditAction.USER_SESSIONS_REVOKED.name(),
					AuditAction.REFRESH_TOKEN_REUSE_DETECTED.name(),
					AuditAction.BACKCHANNEL_LOGOUT_DELIVERED.name(),
					AuditAction.BACKCHANNEL_LOGOUT_FAILED.name()
			)),
			new EventCategory("mfa", List.of(
					AuditAction.MFA_ENABLED.name(),
					AuditAction.MFA_DISABLED.name(),
					AuditAction.MFA_CHALLENGE_FAILURE.name(),
					AuditAction.MFA_RECOVERY_CODE_USED.name(),
					AuditAction.MFA_RECOVERY_CODES_REGENERATED.name(),
					AuditAction.MFA_RESET_BY_ADMIN.name(),
					AuditAction.MFA_POLICY_UPDATED.name(),
					AuditAction.EMAIL_MFA_CONFIG_UPDATED.name(),
					AuditAction.EMAIL_MFA_ENROLLED.name(),
					AuditAction.EMAIL_MFA_DISABLED.name(),
					AuditAction.EMAIL_MFA_VERIFIED.name(),
					AuditAction.EMAIL_MFA_FAILED.name(),
					AuditAction.TRUSTED_DEVICE_CREATED.name(),
					AuditAction.TRUSTED_DEVICE_REVOKED.name(),
					AuditAction.TRUSTED_DEVICES_REVOKED.name(),
					AuditAction.PASSKEY_REGISTERED.name(),
					AuditAction.PASSKEY_REMOVED.name(),
					AuditAction.PASSKEY_REMOVED_BY_ADMIN.name()
			)),
			new EventCategory("users", List.of(
					AuditAction.USER_CREATED.name(),
					AuditAction.USER_UPDATED.name(),
					AuditAction.USER_METADATA_UPDATED.name(),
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
					AuditAction.USER_INVITED.name(),
					AuditAction.USER_INVITATION_RESENT.name(),
					AuditAction.USER_INVITATION_REVOKED.name(),
					AuditAction.USER_INVITATION_ACCEPTED.name(),
					AuditAction.USERS_BULK_IMPORTED.name()
			)),
			new EventCategory("organizations", List.of(
					AuditAction.ORGANIZATION_CREATED.name(),
					AuditAction.ORGANIZATION_UPDATED.name(),
					AuditAction.ORGANIZATION_DELETED.name(),
					AuditAction.ORGANIZATION_BRANDING_UPDATED.name(),
					AuditAction.ORGANIZATION_METADATA_UPDATED.name(),
					AuditAction.ORGANIZATION_MEMBER_ADDED.name(),
					AuditAction.ORGANIZATION_MEMBER_REMOVED.name(),
					AuditAction.ORGANIZATION_MEMBER_ROLES_UPDATED.name(),
					AuditAction.ORGANIZATION_GROUP_LINKED.name(),
					AuditAction.ORGANIZATION_GROUP_UNLINKED.name(),
					AuditAction.ORGANIZATION_GROUP_ROLES_UPDATED.name(),
					AuditAction.ORGANIZATION_ROLE_CREATED.name(),
					AuditAction.ORGANIZATION_ROLE_UPDATED.name(),
					AuditAction.ORGANIZATION_ROLE_DELETED.name(),
					AuditAction.ORGANIZATION_CONNECTION_ADDED.name(),
					AuditAction.ORGANIZATION_CONNECTION_TOGGLED.name(),
					AuditAction.ORGANIZATION_CONNECTION_REMOVED.name(),
					AuditAction.ORGANIZATION_APPLICATION_ADDED.name(),
					AuditAction.ORGANIZATION_APPLICATION_REMOVED.name(),
					AuditAction.ORGANIZATION_APPLICATION_POLICY_UPDATED.name(),
					AuditAction.ORGANIZATION_DOMAIN_ADDED.name(),
					AuditAction.ORGANIZATION_DOMAIN_VERIFIED.name(),
					AuditAction.ORGANIZATION_DOMAIN_UPDATED.name(),
					AuditAction.ORGANIZATION_DOMAIN_DELETED.name(),
					AuditAction.ORGANIZATION_M2M_ACCESS_GRANTED.name(),
					AuditAction.ORGANIZATION_M2M_ACCESS_REVOKED.name(),
					AuditAction.ANY_ORGANIZATION_M2M_ACCESS_UPDATED.name()
			)),
			new EventCategory("rolesGroups", List.of(
					AuditAction.ROLE_CREATED.name(),
					AuditAction.ROLE_UPDATED.name(),
					AuditAction.ROLE_DELETED.name(),
					AuditAction.PERMISSION_CREATED.name(),
					AuditAction.PERMISSION_UPDATED.name(),
					AuditAction.PERMISSION_DELETED.name(),
					AuditAction.ROLE_PERMISSION_ASSIGNED.name(),
					AuditAction.ROLE_PERMISSION_REVOKED.name(),
					AuditAction.USER_ROLE_ASSIGNED.name(),
					AuditAction.USER_ROLE_REVOKED.name(),
					AuditAction.GROUP_CREATED.name(),
					AuditAction.GROUP_UPDATED.name(),
					AuditAction.GROUP_DELETED.name(),
					AuditAction.GROUP_MEMBER_ADDED.name(),
					AuditAction.GROUP_MEMBER_REMOVED.name(),
					AuditAction.GROUP_ROLE_ASSIGNED.name(),
					AuditAction.GROUP_ROLE_REVOKED.name(),
					AuditAction.DELEGATED_ADMIN_GRANTED.name(),
					AuditAction.DELEGATED_ADMIN_UPDATED.name(),
					AuditAction.DELEGATED_ADMIN_REVOKED.name()
			)),
			new EventCategory("clientsKeys", List.of(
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
					AuditAction.JWK_ROTATED.name(),
					AuditAction.JWK_REVOKED.name(),
					AuditAction.IDP_CONFIGURED.name(),
					AuditAction.IDP_DELETED.name(),
					AuditAction.FEDERATED_IDENTITY_LINKED.name(),
					AuditAction.FEDERATED_IDENTITY_UNLINKED.name(),
					AuditAction.SCIM_TOKEN_CREATED.name(),
					AuditAction.SCIM_TOKEN_REVOKED.name(),
					AuditAction.SCIM_TOKEN_DELETED.name()
			)),
			new EventCategory("settingsSecurity", List.of(
					AuditAction.REALM_UPDATED.name(),
					AuditAction.REALM_ENABLED.name(),
					AuditAction.REALM_DISABLED.name(),
					AuditAction.REALM_IMPORTED.name(),
					AuditAction.REALM_EXPORTED.name(),
					AuditAction.ACCESS_MODE_UPDATED.name(),
					AuditAction.ACCESS_RULE_CREATED.name(),
					AuditAction.ACCESS_RULE_DELETED.name(),
					AuditAction.WAITLIST_JOINED.name(),
					AuditAction.WAITLIST_APPROVED.name(),
					AuditAction.WAITLIST_REJECTED.name(),
					AuditAction.WAITLIST_DELETED.name(),
					AuditAction.ATTACK_PROTECTION_UPDATED.name(),
					AuditAction.IP_BLOCK_CREATED.name(),
					AuditAction.IP_BLOCK_REMOVED.name(),
					AuditAction.SECURITY_ALERT_ACKNOWLEDGED.name(),
					AuditAction.SECURITY_ALERT_RESOLVED.name(),
					AuditAction.SMTP_SETTINGS_UPDATED.name(),
					AuditAction.EMAIL_TEMPLATE_UPDATED.name(),
					AuditAction.EMAIL_TEMPLATE_RESET.name(),
					AuditAction.REALM_BRANDING_UPDATED.name(),
					AuditAction.REALM_BRANDING_RESET.name(),
					AuditAction.REALM_FORWARD_AUTH_UPDATED.name()
			))
	);

	private static final List<String> ALLOWED_EVENTS_LIST = EVENT_CATEGORIES.stream()
			.flatMap(category -> category.eventTypes().stream())
			.toList();

	private static final Set<String> ALLOWED_EVENTS_SET =
			Collections.unmodifiableSet(new LinkedHashSet<>(ALLOWED_EVENTS_LIST));

	private WebhookEventCatalog() {
	}

	public static List<EventCategory> categorizedEventTypes() {
		return EVENT_CATEGORIES;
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
