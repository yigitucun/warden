package com.yigitucun.warden.invitation.application;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

import static com.yigitucun.warden.invitation.application.InvitationSupport.DEFAULT_TTL_SECONDS;
import static com.yigitucun.warden.invitation.application.InvitationSupport.nonBlankOr;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireRealmId;
import static com.yigitucun.warden.invitation.application.InvitationSupport.suggestUsername;

@Component
class InvitationEmailDispatcher {

	private final RealmSmtpService realmSmtpService;
	private final EmailTemplateService emailTemplateService;
	private final WardenPublicUrl publicUrl;

	InvitationEmailDispatcher(
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			WardenPublicUrl publicUrl
	) {
		this.realmSmtpService = realmSmtpService;
		this.emailTemplateService = emailTemplateService;
		this.publicUrl = publicUrl;
	}

	boolean isEmailProviderEnabled(UUID realmId) {
		requireRealmId(realmId);
		return this.realmSmtpService.getOrDefaults(realmId).enabled();
	}

	boolean isInvitationTemplateEnabled(UUID realmId) {
		requireRealmId(realmId);
		return this.emailTemplateService.getOrDefault(realmId, EmailTemplateKey.USER_INVITATION).enabled();
	}

	boolean isEmailDeliveryReady(UUID realmId) {
		return isEmailProviderEnabled(realmId) && isInvitationTemplateEnabled(realmId);
	}

	void requireEmailDeliveryReady(UUID realmId) {
		if (!this.realmSmtpService.getOrDefaults(realmId).enabled()) {
			throw new EmailDeliveryException("Email provider is not enabled for this realm");
		}
		if (!this.emailTemplateService.getOrDefault(realmId, EmailTemplateKey.USER_INVITATION).enabled()) {
			throw new EmailDeliveryException("USER_INVITATION email template is disabled for this realm");
		}
	}

	int resolveTtlSeconds(UUID realmId) {
		RealmEmailTemplate template = this.emailTemplateService.getOrDefault(realmId, EmailTemplateKey.USER_INVITATION);
		int configured = template != null ? template.effectiveUrlLifetimeSeconds() : DEFAULT_TTL_SECONDS;
		return configured > 0 ? configured : DEFAULT_TTL_SECONDS;
	}

	void sendInvitationEmail(
			Realm realm,
			@Nullable Organization org,
			String email,
			@Nullable String clientId,
			@Nullable String inviterName,
			List<String> roleNames,
			String rawToken,
			int ttlSeconds
	) {
		String acceptUrl = this.publicUrl.baseUrl()
				+ "/realms/" + realm.name() + "/invitations/accept?token=" + rawToken;
		String effectiveInviter = (inviterName != null && !inviterName.isBlank())
				? inviterName
				: nonBlankOr(realm.displayName(), realm.name());
		String rolesDisplay = roleNames.isEmpty() ? "—" : String.join(", ", roleNames);
		String lifetimeMinutes = Integer.toString(Math.max(1, Math.round(ttlSeconds / 60.0f)));

		Map<String, String> extras = new LinkedHashMap<>();
		extras.put("url", acceptUrl);
		extras.put("url_lifetime_minutes", lifetimeMinutes);
		extras.put("inviter.name", effectiveInviter);
		extras.put("roles.name", rolesDisplay);
		if (org != null) {
			extras.put("organization.id", org.publicId());
			extras.put("organization.name", org.name());
			extras.put("organization.display_name", org.displayName());
			extras.put("organization.branding.logo_url", org.logoUrl() != null ? org.logoUrl() : "");
		}
		else {
			extras.put("organization.id", "");
			extras.put("organization.name", "");
			extras.put("organization.display_name", "");
			extras.put("organization.branding.logo_url", "");
		}

		EmailRecipient recipient = new EmailRecipient(email, suggestUsername(email), null, null);
		this.emailTemplateService.sendTransactionalEmailOrThrow(
				realm,
				EmailTemplateKey.USER_INVITATION,
				recipient,
				clientId,
				extras
		);
	}

}
