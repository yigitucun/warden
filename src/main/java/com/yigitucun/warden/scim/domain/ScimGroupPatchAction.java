package com.yigitucun.warden.scim.domain;

import java.util.List;

import org.jspecify.annotations.Nullable;

/**
 * Normalized, validated mutations extracted from an RFC 7644 {@code PatchOp} request for a SCIM Group.
 */
public sealed interface ScimGroupPatchAction
		permits ScimGroupPatchAction.SetDisplayName,
		ScimGroupPatchAction.SetExternalId,
		ScimGroupPatchAction.AddMembers,
		ScimGroupPatchAction.RemoveMembers,
		ScimGroupPatchAction.ClearMembers,
		ScimGroupPatchAction.ReplaceMembers {

	record SetDisplayName(String value) implements ScimGroupPatchAction {
	}

	record SetExternalId(@Nullable String value) implements ScimGroupPatchAction {
	}

	record AddMembers(List<String> memberValues) implements ScimGroupPatchAction {

		public AddMembers {
			memberValues = memberValues == null ? List.of() : List.copyOf(memberValues);
		}

	}

	record RemoveMembers(List<String> memberValues) implements ScimGroupPatchAction {

		public RemoveMembers {
			memberValues = memberValues == null ? List.of() : List.copyOf(memberValues);
		}

	}

	record ClearMembers() implements ScimGroupPatchAction {
	}

	record ReplaceMembers(List<String> memberValues) implements ScimGroupPatchAction {

		public ReplaceMembers {
			memberValues = memberValues == null ? List.of() : List.copyOf(memberValues);
		}

	}

}
