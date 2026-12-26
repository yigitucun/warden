package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;

import com.yigitucun.warden.realm.domain.Realm;

public record AdminLayoutModel(
		String activeNav,
		Realm activeRealm,
		List<Realm> realms,
		boolean hasMoreRealms,
		String username,
		String logoutRealmName,
		String csrfHeaderName,
		String csrfParameterName,
		String csrfToken,
		List<AdminBreadcrumbItem> breadcrumbs
) {

	public AdminLayoutModel {
		breadcrumbs = breadcrumbs != null ? List.copyOf(breadcrumbs) : List.of();
	}

	public AdminLayoutModel(
			String activeNav,
			Realm activeRealm,
			List<Realm> realms,
			String username,
			String logoutRealmName,
			String csrfHeaderName,
			String csrfParameterName,
			String csrfToken
	) {
		this(activeNav, activeRealm, realms, false, username, logoutRealmName, csrfHeaderName, csrfParameterName, csrfToken, List.of());
	}

	public AdminLayoutModel(
			String activeNav,
			Realm activeRealm,
			List<Realm> realms,
			boolean hasMoreRealms,
			String username,
			String logoutRealmName,
			String csrfHeaderName,
			String csrfParameterName,
			String csrfToken
	) {
		this(activeNav, activeRealm, realms, hasMoreRealms, username, logoutRealmName, csrfHeaderName, csrfParameterName, csrfToken, List.of());
	}

	private static final DateTimeFormatter TIMESTAMP_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
			.withZone(ZoneOffset.UTC);
	private static final DateTimeFormatter VERBOSE_UTC_FORMATTER = DateTimeFormatter.ofPattern("dd MMM yyyy HH:mm", Locale.ENGLISH)
			.withZone(ZoneOffset.UTC);

	public String activeNavLabelKey() {
		if (this.activeNav == null) {
			return "admin.nav.overview";
		}
		return switch (this.activeNav) {
			case "realms" -> "admin.nav.realms";
			case "realm-settings" -> "admin.nav.settings";
			case "users" -> "admin.nav.users";
			case "invitations" -> "admin.nav.invitations";
			case "groups" -> "admin.nav.groups";
			case "organizations" -> "admin.nav.organizations";
			case "roles" -> "admin.nav.roles";
			case "clients" -> "admin.nav.clients";
			case "apis" -> "admin.nav.apis";
			case "identity-providers" -> "admin.nav.identityProviders";
			case "keys" -> "admin.nav.keys";
			case "mfa" -> "admin.nav.mfa";
			case "security-center" -> "admin.nav.securityCenter";
			case "attack-protection" -> "admin.nav.attackProtection";
			case "email" -> "admin.nav.email";
			case "email-templates" -> "admin.nav.emailTemplates";
			case "branding" -> "admin.nav.branding";
			case "forward-auth" -> "admin.nav.forwardAuth";
			case "webhooks" -> "admin.nav.webhooks";
			case "sessions" -> "admin.nav.sessions";
			case "audit-logs" -> "admin.nav.auditLogs";
			default -> "admin.nav.overview";
		};
	}

	public static String formatTimestamp(Instant instant) {
		if (instant == null) {
			return "-";
		}
		return TIMESTAMP_FORMATTER.format(instant) + " UTC";
	}

	public static String formatUtcTimestampVerbose(Instant instant) {
		if (instant == null) {
			return "-";
		}
		return VERBOSE_UTC_FORMATTER.format(instant) + " UTC";
	}

}
