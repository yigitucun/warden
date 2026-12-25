package com.yigitucun.warden.resourceserver.application;

import java.util.List;

import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;

public record ClientApiAccessView(
		ResourceServer resourceServer,
		List<ResourceServerScope> definedScopes,
		boolean userDelegatedSupported,
		boolean userDelegatedEnabled,
		List<String> userDelegatedScopes,
		boolean clientM2mSupported,
		boolean clientM2mEnabled,
		List<String> clientM2mScopes
) {

	public ClientApiAccessView {
		definedScopes = definedScopes == null ? List.of() : List.copyOf(definedScopes);
		userDelegatedScopes = userDelegatedScopes == null ? List.of() : List.copyOf(userDelegatedScopes);
		clientM2mScopes = clientM2mScopes == null ? List.of() : List.copyOf(clientM2mScopes);
	}

	public int userDelegatedProgressPercent() {
		return calculatePercent(this.userDelegatedEnabled, this.userDelegatedScopes.size(), this.definedScopes.size());
	}

	public int clientM2mProgressPercent() {
		return calculatePercent(this.clientM2mEnabled, this.clientM2mScopes.size(), this.definedScopes.size());
	}

	private static int calculatePercent(boolean enabled, int granted, int total) {
		if (!enabled || total <= 0) {
			return 0;
		}
		int pct = (int) Math.round((granted * 100.0) / total);
		return Math.max(0, Math.min(100, pct));
	}

}
