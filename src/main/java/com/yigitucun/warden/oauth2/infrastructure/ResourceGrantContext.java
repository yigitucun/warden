package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;

import org.jspecify.annotations.Nullable;

public final class ResourceGrantContext {

	private static final ThreadLocal<ResolvedResourceGrant> CURRENT = new ThreadLocal<>();

	private ResourceGrantContext() {
	}

	public static void set(ResolvedResourceGrant grant) {
		CURRENT.set(grant);
	}

	public static @Nullable ResolvedResourceGrant current() {
		return CURRENT.get();
	}

	public static void clear() {
		CURRENT.remove();
	}

	public record ResolvedResourceGrant(
			List<String> audiences,
			@Nullable Integer accessTokenTtlSeconds
	) {

		public ResolvedResourceGrant {
			audiences = audiences == null ? List.of() : List.copyOf(audiences);
		}

	}

}
