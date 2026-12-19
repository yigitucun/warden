package com.yigitucun.warden.email.application;

import java.util.UUID;

public interface EmailSender {

	void send(UUID realmId, String toAddress, String subject, String plainTextBody, String htmlBody);

}
