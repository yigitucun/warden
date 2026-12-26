package com.yigitucun.warden.invitation.application;

public class InvalidInvitationTokenException extends RuntimeException {

	public InvalidInvitationTokenException(String message) {
		super(message);
	}

}
