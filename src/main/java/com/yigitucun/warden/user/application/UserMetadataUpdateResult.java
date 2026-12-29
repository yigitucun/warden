package com.yigitucun.warden.user.application;

import java.util.List;

import com.yigitucun.warden.user.domain.User;

public record UserMetadataUpdateResult(
		User user,
		List<String> changedPublicKeys,
		List<String> changedPrivateKeys
) {

	public UserMetadataUpdateResult {
		changedPublicKeys = changedPublicKeys == null ? List.of() : List.copyOf(changedPublicKeys);
		changedPrivateKeys = changedPrivateKeys == null ? List.of() : List.copyOf(changedPrivateKeys);
	}

	public boolean hasChanges() {
		return !this.changedPublicKeys.isEmpty() || !this.changedPrivateKeys.isEmpty();
	}

	public String auditDetails() {
		StringBuilder sb = new StringBuilder();
		if (!this.changedPublicKeys.isEmpty()) {
			sb.append("public=").append(this.changedPublicKeys);
		}
		if (!this.changedPrivateKeys.isEmpty()) {
			if (!sb.isEmpty()) {
				sb.append("; ");
			}
			sb.append("private=").append(this.changedPrivateKeys);
		}
		return sb.isEmpty() ? "no changes" : sb.toString();
	}

}
