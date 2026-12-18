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
		String username,
		String logoutRealmName,
		String csrfHeaderName,
		String csrfParameterName,
		String csrfToken
) {

	private static final DateTimeFormatter TIMESTAMP_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
			.withZone(ZoneOffset.UTC);

	public static String formatTimestamp(Instant instant) {
		if (instant == null) {
			return "-";
		}
		return TIMESTAMP_FORMATTER.format(instant) + " UTC";
	}

}
