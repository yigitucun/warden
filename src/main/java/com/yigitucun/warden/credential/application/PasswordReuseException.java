package com.yigitucun.warden.credential.application;

/**
 * Thrown when a user attempts to reuse their current password or one of their recently used
 * passwords within the realm's {@code password_history_count} window.
 */
public class PasswordReuseException extends RuntimeException {

	private final int historyCount;

	public PasswordReuseException(int historyCount) {
		super("Password cannot match your current password or any of your last " + historyCount + " passwords");
		this.historyCount = historyCount;
	}

	public int getHistoryCount() {
		return this.historyCount;
	}

}
