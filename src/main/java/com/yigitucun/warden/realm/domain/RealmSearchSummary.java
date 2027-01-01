package com.yigitucun.warden.realm.domain;

import java.util.UUID;

import org.jspecify.annotations.Nullable;

/**
 * Lightweight immutable projection returned by realm search queries (for example, the admin realm switcher),
 * avoiding partial hydration of full {@link Realm} domain entities.
 */
public record RealmSearchSummary(
		UUID id,
		String name,
		@Nullable String displayName,
		boolean enabled
) {

	public static RealmSearchSummary from(Realm realm) {
		return new RealmSearchSummary(realm.id(), realm.name(), realm.displayName(), realm.enabled());
	}

}
