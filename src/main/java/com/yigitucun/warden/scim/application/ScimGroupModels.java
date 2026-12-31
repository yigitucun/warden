package com.yigitucun.warden.scim.application;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.group.domain.Group;
import org.jspecify.annotations.Nullable;

public final class ScimGroupModels {

	private ScimGroupModels() {
	}

	public record ScimGroupInput(
			String displayName,
			@Nullable String externalId,
			List<String> memberValues
	) {

		public ScimGroupInput {
			memberValues = memberValues == null ? List.of() : List.copyOf(memberValues);
		}

	}

	public record ScimGroupMemberView(
			UUID userId,
			String username,
			@Nullable String firstName,
			@Nullable String lastName
	) {

		public String displayName() {
			boolean hasFirst = this.firstName != null && !this.firstName.isBlank();
			boolean hasLast = this.lastName != null && !this.lastName.isBlank();
			if (hasFirst && hasLast) {
				return this.firstName.trim() + " " + this.lastName.trim();
			}
			if (hasFirst) {
				return this.firstName.trim();
			}
			if (hasLast) {
				return this.lastName.trim();
			}
			return this.username;
		}

	}

	public record ScimGroupView(
			Group group,
			@Nullable List<ScimGroupMemberView> members
	) {

		public ScimGroupView {
			members = members == null ? null : List.copyOf(members);
		}

	}

	public record ScimGroupPage(
			List<Group> groups,
			@Nullable Map<UUID, List<ScimGroupMemberView>> membersByGroupId,
			long totalResults,
			int startIndex
	) {

		public ScimGroupPage {
			groups = groups == null ? List.of() : List.copyOf(groups);
		}

	}

}
