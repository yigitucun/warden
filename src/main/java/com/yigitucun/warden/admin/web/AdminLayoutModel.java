package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;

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
		String csrfToken
) {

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
		this(activeNav, activeRealm, realms, false, username, logoutRealmName, csrfHeaderName, csrfParameterName, csrfToken);
	}

	private static final DateTimeFormatter TIMESTAMP_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
			.withZone(ZoneOffset.UTC);

	public String activeNavLabelKey() {
		if (this.activeNav == null) {
			return "admin.nav.overview";
		}
		return switch (this.activeNav) {
			case "realms" -> "admin.nav.realms";
			case "users" -> "admin.nav.users";
			case "groups" -> "admin.nav.groups";
			case "roles" -> "admin.nav.roles";
			case "clients" -> "admin.nav.clients";
			case "identity-providers" -> "admin.nav.identityProviders";
			case "keys" -> "admin.nav.keys";
			case "email" -> "admin.nav.email";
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

}
