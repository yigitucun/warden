package com.yigitucun.warden.email.application;

import java.util.UUID;

public interface EmailSender {

	void send(UUID realmId, String toAddress, String subject, String plainTextBody, String htmlBody);

	default void send(
			UUID realmId,
			String fromAddressOverride,
			String toAddress,
			String subject,
			String plainTextBody,
			String htmlBody
	) {
		send(realmId, toAddress, subject, plainTextBody, htmlBody);
	}

}
