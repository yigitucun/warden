package com.yigitucun.warden.email.application;

import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;

/**
 * Strategy interface for sending transactional emails via SMTP or allowlisted provider HTTP APIs.
 *
 * <p>Implementations must never log API keys, passwords, or Authorization headers.
 */
public interface EmailTransport {

	boolean supports(EmailProviderType providerType);

	void send(
			RealmSmtpSettings settings,
			String fromEmail,
			String fromName,
			String toAddress,
			String subject,
			String plainTextBody,
			String htmlBody
	);

}
