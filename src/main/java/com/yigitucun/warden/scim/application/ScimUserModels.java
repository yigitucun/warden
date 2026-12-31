package com.yigitucun.warden.scim.application;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;

public final class ScimUserModels {

	private ScimUserModels() {
	}

	public record ScimUserInput(
			String userName,
			@Nullable String email,
			@Nullable String firstName,
			@Nullable String lastName,
			@Nullable String externalId,
			@Nullable Boolean active
	) {
	}

	public record ScimUserGroupView(
			UUID groupId,
			String displayName
	) {
	}

	public record ScimUserView(
			User user,
			@Nullable List<ScimUserGroupView> groups
	) {

		public ScimUserView {
			groups = groups == null ? null : List.copyOf(groups);
		}

	}

	public record ScimUserPage(
			List<User> users,
			@Nullable Map<UUID, List<ScimUserGroupView>> groupsByUserId,
			long totalResults,
			int startIndex
	) {

		public ScimUserPage {
			users = users == null ? List.of() : List.copyOf(users);
		}

		public ScimUserPage(List<User> users, long totalResults, int startIndex) {
			this(users, Map.of(), totalResults, startIndex);
		}

	}

	public record ParsedName(@Nullable String firstName, @Nullable String lastName) {

		public static ParsedName splitFormatted(@Nullable String formatted) {
			if (formatted == null || formatted.isBlank()) {
				return new ParsedName(null, null);
			}
			String trimmed = formatted.trim();
			int spaceIdx = -1;
			for (int i = 0; i < trimmed.length(); i++) {
				if (Character.isWhitespace(trimmed.charAt(i))) {
					spaceIdx = i;
					break;
				}
			}
			if (spaceIdx < 0) {
				return new ParsedName(trimmed, null);
			}
			String first = trimmed.substring(0, spaceIdx).trim();
			String last = trimmed.substring(spaceIdx + 1).trim();
			return new ParsedName(first.isEmpty() ? null : first, last.isEmpty() ? null : last);
		}

	}

}
