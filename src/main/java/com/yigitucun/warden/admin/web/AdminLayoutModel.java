package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;

import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.RealmSearchSummary;
import com.yigitucun.warden.web.WardenLocalizer;

public record AdminLayoutModel(
		String activeNav,
		Realm activeRealm,
		List<RealmSearchSummary> realms,
		boolean hasMoreRealms,
		String username,
		String userDisplayName,
		String userEmail,
		String logoutRealmName,
		String discoveryUrl,
		String jwksUrl,
		boolean canManageRealms,
		boolean readOnly,
		String csrfHeaderName,
		String csrfParameterName,
		String csrfToken,
		List<AdminBreadcrumbItem> breadcrumbs
) {

	public AdminLayoutModel {
		realms = realms != null ? List.copyOf(realms) : List.of();
		breadcrumbs = breadcrumbs != null ? List.copyOf(breadcrumbs) : List.of();
		userDisplayName = (userDisplayName != null && !userDisplayName.isBlank())
				? userDisplayName
				: (username != null ? username : "");
		userEmail = userEmail != null ? userEmail : "";
		discoveryUrl = discoveryUrl != null ? discoveryUrl : "";
		jwksUrl = jwksUrl != null ? jwksUrl : "";
	}

	public AdminLayoutModel(
			String activeNav,
			Realm activeRealm,
			List<RealmSearchSummary> realms,
			boolean hasMoreRealms,
			String username,
			String userDisplayName,
			String userEmail,
			String logoutRealmName,
			String discoveryUrl,
			String jwksUrl,
			boolean canManageRealms,
			String csrfHeaderName,
			String csrfParameterName,
			String csrfToken,
			List<AdminBreadcrumbItem> breadcrumbs
	) {
		this(activeNav, activeRealm, realms, hasMoreRealms, username, userDisplayName, userEmail, logoutRealmName, discoveryUrl, jwksUrl, canManageRealms, false, csrfHeaderName, csrfParameterName, csrfToken, breadcrumbs);
	}

	public boolean canEditActiveRealm() {
		return !this.readOnly;
	}

	public boolean isDelegatedAdmin() {
		return !this.canManageRealms;
	}

	public AdminLayoutModel(
			String activeNav,
			Realm activeRealm,
			List<RealmSearchSummary> realms,
			String username,
			String logoutRealmName,
			String csrfHeaderName,
			String csrfParameterName,
			String csrfToken
	) {
		this(activeNav, activeRealm, realms, false, username, username, "", logoutRealmName, "", "", true, csrfHeaderName, csrfParameterName, csrfToken, List.of());
	}

	public AdminLayoutModel(
			String activeNav,
			Realm activeRealm,
			List<RealmSearchSummary> realms,
			boolean hasMoreRealms,
			String username,
			String logoutRealmName,
			String csrfHeaderName,
			String csrfParameterName,
			String csrfToken
	) {
		this(activeNav, activeRealm, realms, hasMoreRealms, username, username, "", logoutRealmName, "", "", true, csrfHeaderName, csrfParameterName, csrfToken, List.of());
	}

	public AdminLayoutModel(
			String activeNav,
			Realm activeRealm,
			List<RealmSearchSummary> realms,
			boolean hasMoreRealms,
			String username,
			String logoutRealmName,
			String csrfHeaderName,
			String csrfParameterName,
			String csrfToken,
			List<AdminBreadcrumbItem> breadcrumbs
	) {
		this(activeNav, activeRealm, realms, hasMoreRealms, username, username, "", logoutRealmName, "", "", true, csrfHeaderName, csrfParameterName, csrfToken, breadcrumbs);
	}

	public String userInitials() {
		String source = (this.userDisplayName != null && !this.userDisplayName.isBlank())
				? this.userDisplayName.trim()
				: (this.username != null ? this.username.trim() : "");
		if (source.isEmpty()) {
			return "?";
		}
		String[] parts = source.split("\\s+");
		if (parts.length >= 2 && !parts[0].isEmpty() && !parts[parts.length - 1].isEmpty()) {
			return (parts[0].substring(0, 1) + parts[parts.length - 1].substring(0, 1)).toUpperCase(Locale.ROOT);
		}
		return source.substring(0, Math.min(2, source.length())).toUpperCase(Locale.ROOT);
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
			case "waitlist" -> "admin.nav.waitlist";
			case "scim" -> "admin.nav.scim";
			case "groups" -> "admin.nav.groups";
			case "organizations" -> "admin.nav.organizations";
			case "roles" -> "admin.nav.roles";
			case "permissions" -> "admin.nav.permissions";
			case "clients" -> "admin.nav.clients";
			case "apis" -> "admin.nav.apis";
			case "identity-providers" -> "admin.nav.identityProviders";
			case "keys" -> "admin.nav.keys";
			case "mfa" -> "admin.nav.mfa";
			case "security-center" -> "admin.nav.securityCenter";
			case "attack-protection" -> "admin.nav.attackProtection";
			case "access-rules" -> "admin.nav.accessRules";
			case "email" -> "admin.nav.email";
			case "email-templates" -> "admin.nav.emailTemplates";
			case "branding" -> "admin.nav.branding";
			case "forward-auth" -> "admin.nav.forwardAuth";
			case "webhooks" -> "admin.nav.webhooks";
			case "sessions" -> "admin.nav.sessions";
			case "audit-logs" -> "admin.nav.auditLogs";
			case "delegated-admins" -> "admin.nav.delegatedAdmins";
			default -> "admin.nav.overview";
		};
	}

	public String activeSidebarGroup() {
		if (this.activeNav == null) {
			return "";
		}
		return switch (this.activeNav) {
			case "users", "organizations", "groups", "roles", "permissions", "invitations", "waitlist", "scim" -> "directory";
			case "clients", "apis", "identity-providers", "forward-auth" -> "applications";
			case "mfa", "attack-protection", "access-rules", "keys", "sessions" -> "security";
			case "security-center", "audit-logs", "webhooks" -> "monitoring";
			case "realm-settings", "email", "email-templates", "branding", "delegated-admins" -> "configuration";
			default -> "";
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

	public static String formatUtcTimestampVerbose(Instant instant, WardenLocalizer localizer) {
		if (instant == null) {
			return "-";
		}
		if (localizer == null) {
			return formatUtcTimestampVerbose(instant);
		}
		ZonedDateTime zdt = instant.atZone(ZoneOffset.UTC);
		String month = localizer.text("common.month.short." + zdt.getMonthValue());
		return String.format(Locale.ROOT, "%02d %s %04d %02d:%02d UTC",
				zdt.getDayOfMonth(), month, zdt.getYear(), zdt.getHour(), zdt.getMinute());
	}

	private static final String[] ENGLISH_SHORT_MONTHS = {
			"Jan", "Feb", "Mar", "Apr", "May", "Jun",
			"Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
	};

	public static List<String> localizeChartLabels(List<String> labels, WardenLocalizer localizer) {
		if (labels == null || labels.isEmpty() || localizer == null || !"tr".equalsIgnoreCase(localizer.languageCode())) {
			return labels;
		}
		return labels.stream()
				.map(label -> localizeMonthToken(label, localizer))
				.toList();
	}

	private static String localizeMonthToken(String label, WardenLocalizer localizer) {
		if (label == null || label.isEmpty()) {
			return label;
		}
		String result = label;
		for (int i = 0; i < ENGLISH_SHORT_MONTHS.length; i++) {
			String en = ENGLISH_SHORT_MONTHS[i];
			if (result.contains(en)) {
				String localized = localizer.text("common.month.short." + (i + 1));
				result = result.replaceAll("\\b" + en + "\\b", localized);
			}
		}
		return result;
	}

}
