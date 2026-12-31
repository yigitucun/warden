package com.yigitucun.warden.scim.domain;

import org.jspecify.annotations.Nullable;

/**
 * Normalized, validated mutations extracted from an RFC 7644 {@code PatchOp} request for a SCIM User.
 */
public sealed interface ScimUserPatchAction
		permits ScimUserPatchAction.SetUserName,
		ScimUserPatchAction.SetExternalId,
		ScimUserPatchAction.SetEmail,
		ScimUserPatchAction.SetGivenName,
		ScimUserPatchAction.SetFamilyName,
		ScimUserPatchAction.SetFormattedName,
		ScimUserPatchAction.ClearName,
		ScimUserPatchAction.SetActive {

	record SetUserName(String value) implements ScimUserPatchAction {
	}

	record SetExternalId(@Nullable String value) implements ScimUserPatchAction {
	}

	record SetEmail(@Nullable String value) implements ScimUserPatchAction {
	}

	record SetGivenName(@Nullable String value) implements ScimUserPatchAction {
	}

	record SetFamilyName(@Nullable String value) implements ScimUserPatchAction {
	}

	record SetFormattedName(@Nullable String value) implements ScimUserPatchAction {
	}

	record ClearName() implements ScimUserPatchAction {
	}

	record SetActive(boolean value) implements ScimUserPatchAction {
	}

}
