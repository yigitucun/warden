package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.realm.domain.Realm;

public record AdminLayoutModel(
		String activeNav,
		Realm activeRealm,
		List<Realm> realms,
		String username,
		String logoutRealmName,
		String csrfParameterName,
		String csrfToken
) {
}
