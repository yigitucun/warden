package com.yigitucun.warden.passkey.application;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.passkey.domain.UserPasskey;

public final class PasskeyWebDtos {

	private PasskeyWebDtos() {
	}

	public record PasskeyLoginOptionsRequest(String username) {
	}

	public record PasskeyLoginVerifyResponse(
			String status,
			String redirectUrl,
			boolean uvVerified
	) {
	}

	public record PasskeyRenameRequest(String label) {
	}

	public record PasskeySummaryResponse(
			UUID id,
			String label,
			List<String> transports,
			boolean backupEligible,
			boolean backupState,
			boolean uvInitialized,
			Instant createdAt,
			Instant lastUsedAt
	) {

		public static PasskeySummaryResponse from(UserPasskey passkey) {
			return new PasskeySummaryResponse(
					passkey.id(),
					passkey.label(),
					passkey.transports(),
					passkey.backupEligible(),
					passkey.backupState(),
					passkey.uvInitialized(),
					passkey.createdAt(),
					passkey.lastUsedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record PasskeyErrorResponse(
			int status,
			String error,
			String message,
			String redirectUrl
	) {

		public PasskeyErrorResponse(int status, String error, String message) {
			this(status, error, message, null);
		}

	}

}
