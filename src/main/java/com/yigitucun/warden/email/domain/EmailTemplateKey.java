package com.yigitucun.warden.email.domain;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Email templates supported by real Warden authentication, self-service, and security flows.
 */
public enum EmailTemplateKey {

	VERIFICATION_EMAIL(
			true,
			true,
			86_400,
			"mail-open",
			"admin.emailTemplates.template.VERIFICATION_EMAIL.title",
			"admin.emailTemplates.template.VERIFICATION_EMAIL.description",
			"admin.emailTemplates.template.VERIFICATION_EMAIL.flowNote",
			"{{ url }}",
			List.of(
					new EmailTemplateVariable(
							"url",
							"admin.emailTemplates.var.url",
							"https://id.example.com/realms/acme/verify-email?token=sample-token",
							true
					),
					new EmailTemplateVariable(
							"url_lifetime_minutes",
							"admin.emailTemplates.var.url_lifetime_minutes",
							"1440",
							true
					)
			)
	),
	PASSWORD_RESET(
			true,
			true,
			1_800,
			"key-round",
			"admin.emailTemplates.template.PASSWORD_RESET.title",
			"admin.emailTemplates.template.PASSWORD_RESET.description",
			"admin.emailTemplates.template.PASSWORD_RESET.flowNote",
			"{{ url }}",
			List.of(
					new EmailTemplateVariable(
							"url",
							"admin.emailTemplates.var.url",
							"https://id.example.com/realms/acme/reset-password?token=sample-token",
							true
					),
					new EmailTemplateVariable(
							"url_lifetime_minutes",
							"admin.emailTemplates.var.url_lifetime_minutes",
							"30",
							true
					)
			)
	),
	WELCOME_EMAIL(
			false,
			false,
			null,
			"user-check",
			"admin.emailTemplates.template.WELCOME_EMAIL.title",
			"admin.emailTemplates.template.WELCOME_EMAIL.description",
			"admin.emailTemplates.template.WELCOME_EMAIL.flowNote",
			"{{ login_url }}",
			List.of(
					new EmailTemplateVariable(
							"login_url",
							"admin.emailTemplates.var.login_url",
							"https://id.example.com/realms/acme/login",
							true
					)
			)
	),
	BLOCKED_ACCOUNT(
			false,
			false,
			null,
			"shield-ban",
			"admin.emailTemplates.template.BLOCKED_ACCOUNT.title",
			"admin.emailTemplates.template.BLOCKED_ACCOUNT.description",
			"admin.emailTemplates.template.BLOCKED_ACCOUNT.flowNote",
			"{{ lockout_duration_minutes }}",
			List.of(
					new EmailTemplateVariable(
							"lockout_duration_minutes",
							"admin.emailTemplates.var.lockout_duration_minutes",
							"15",
							true
					),
					new EmailTemplateVariable(
							"source_ip",
							"admin.emailTemplates.var.source_ip",
							"203.0.113.42",
							true
					),
					new EmailTemplateVariable(
							"occurred_at",
							"admin.emailTemplates.var.occurred_at",
							"2026-12-25 12:00 UTC",
							true
					)
			)
	),
	PASSWORD_BREACH_ALERT(
			false,
			false,
			null,
			"shield-alert",
			"admin.emailTemplates.template.PASSWORD_BREACH_ALERT.title",
			"admin.emailTemplates.template.PASSWORD_BREACH_ALERT.description",
			"admin.emailTemplates.template.PASSWORD_BREACH_ALERT.flowNote",
			"{{ flow_name }}",
			List.of(
					new EmailTemplateVariable(
							"flow_name",
							"admin.emailTemplates.var.flow_name",
							"Password change",
							true
					),
					new EmailTemplateVariable(
							"occurred_at",
							"admin.emailTemplates.var.occurred_at",
							"2026-12-25 12:00 UTC",
							true
					)
			)
	),
	USER_INVITATION(
			true,
			true,
			604_800,
			"send",
			"admin.emailTemplates.template.USER_INVITATION.title",
			"admin.emailTemplates.template.USER_INVITATION.description",
			"admin.emailTemplates.template.USER_INVITATION.flowNote",
			"{{ url }}",
			List.of(
					new EmailTemplateVariable(
							"url",
							"admin.emailTemplates.var.url",
							"https://id.example.com/realms/acme/invitations/accept?token=sample-token",
							true
					),
					new EmailTemplateVariable(
							"url_lifetime_minutes",
							"admin.emailTemplates.var.url_lifetime_minutes",
							"10080",
							true
					),
					new EmailTemplateVariable(
							"inviter.name",
							"admin.emailTemplates.var.inviter.name",
							"Alex Rivera",
							true
					),
					new EmailTemplateVariable(
							"roles.name",
							"admin.emailTemplates.var.roles.name",
							"member",
							true
					),
					new EmailTemplateVariable(
							"organization.id",
							"admin.emailTemplates.var.organization.id",
							"org_aBcDeFgHiJkLmNoP",
							true
					),
					new EmailTemplateVariable(
							"organization.name",
							"admin.emailTemplates.var.organization.name",
							"acme-corp",
							true
					),
					new EmailTemplateVariable(
							"organization.display_name",
							"admin.emailTemplates.var.organization.display_name",
							"Acme Corp",
							true
					),
					new EmailTemplateVariable(
							"organization.branding.logo_url",
							"admin.emailTemplates.var.organization.branding.logo_url",
							"https://example.com/logo.png",
							true
					)
			)
	),
	EMAIL_MFA_CODE(
			true,
			false,
			null,
			"shield-check",
			"admin.emailTemplates.template.EMAIL_MFA_CODE.title",
			"admin.emailTemplates.template.EMAIL_MFA_CODE.description",
			"admin.emailTemplates.template.EMAIL_MFA_CODE.flowNote",
			"{{ code }}",
			List.of(
					new EmailTemplateVariable(
							"code",
							"admin.emailTemplates.var.code",
							"482910",
							true
					),
					new EmailTemplateVariable(
							"code_lifetime_minutes",
							"admin.emailTemplates.var.code_lifetime_minutes",
							"5",
							true
					)
			)
	),
	PASSWORDLESS_EMAIL_OTP(
			true,
			false,
			null,
			"mail",
			"admin.emailTemplates.template.PASSWORDLESS_EMAIL_OTP.title",
			"admin.emailTemplates.template.PASSWORDLESS_EMAIL_OTP.description",
			"admin.emailTemplates.template.PASSWORDLESS_EMAIL_OTP.flowNote",
			"{{ code }}",
			List.of(
					new EmailTemplateVariable(
							"code",
							"admin.emailTemplates.var.code",
							"482910",
							true
					),
					new EmailTemplateVariable(
							"code_lifetime_minutes",
							"admin.emailTemplates.var.code_lifetime_minutes",
							"10",
							true
					)
			)
	),
	PASSWORDLESS_MAGIC_LINK(
			true,
			true,
			900,
			"link-2",
			"admin.emailTemplates.template.PASSWORDLESS_MAGIC_LINK.title",
			"admin.emailTemplates.template.PASSWORDLESS_MAGIC_LINK.description",
			"admin.emailTemplates.template.PASSWORDLESS_MAGIC_LINK.flowNote",
			"{{ url }}",
			List.of(
					new EmailTemplateVariable(
							"url",
							"admin.emailTemplates.var.url",
							"https://id.example.com/realms/acme/login/magic?token=sample-token",
							true
					),
					new EmailTemplateVariable(
							"url_lifetime_minutes",
							"admin.emailTemplates.var.url_lifetime_minutes",
							"15",
							true
					)
			)
	),
	EMAIL_VERIFICATION_CODE(
			true,
			false,
			null,
			"mail-open",
			"admin.emailTemplates.template.EMAIL_VERIFICATION_CODE.title",
			"admin.emailTemplates.template.EMAIL_VERIFICATION_CODE.description",
			"admin.emailTemplates.template.EMAIL_VERIFICATION_CODE.flowNote",
			"{{ code }}",
			List.of(
					new EmailTemplateVariable(
							"code",
							"admin.emailTemplates.var.code",
							"482910",
							true
					),
					new EmailTemplateVariable(
							"code_lifetime_minutes",
							"admin.emailTemplates.var.code_lifetime_minutes",
							"15",
							true
					)
			)
	);

	public static final List<EmailTemplateVariable> COMMON_VARIABLES = List.of(
			new EmailTemplateVariable("realm.name", "admin.emailTemplates.var.realm.name", "Acme Corp", false),
			new EmailTemplateVariable("support_email", "admin.emailTemplates.var.support_email", "support@example.com", false),
			new EmailTemplateVariable("support_url", "admin.emailTemplates.var.support_url", "https://example.com/support", false),
			new EmailTemplateVariable("application.name", "admin.emailTemplates.var.application.name", "Acme Web App", false),
			new EmailTemplateVariable("application.client_id", "admin.emailTemplates.var.application.client_id", "acme-web", false),
			new EmailTemplateVariable("user.email", "admin.emailTemplates.var.user.email", "jane.doe@example.com", false),
			new EmailTemplateVariable("user.username", "admin.emailTemplates.var.user.username", "jane.doe", false),
			new EmailTemplateVariable("user.name", "admin.emailTemplates.var.user.name", "Jane Doe", false),
			new EmailTemplateVariable("user.given_name", "admin.emailTemplates.var.user.given_name", "Jane", false),
			new EmailTemplateVariable("user.family_name", "admin.emailTemplates.var.user.family_name", "Doe", false)
	);

	private final boolean defaultEnabled;
	private final boolean supportsLinkSettings;
	private final Integer defaultUrlLifetimeSeconds;
	private final String iconName;
	private final String titleKey;
	private final String descriptionKey;
	private final String flowNoteKey;
	private final String primaryPlaceholder;
	private final List<EmailTemplateVariable> templateSpecificVariables;
	private volatile List<EmailTemplateVariable> allVariables;
	private volatile Set<String> allowedVariableNames;

	EmailTemplateKey(
			boolean defaultEnabled,
			boolean supportsLinkSettings,
			Integer defaultUrlLifetimeSeconds,
			String iconName,
			String titleKey,
			String descriptionKey,
			String flowNoteKey,
			String primaryPlaceholder,
			List<EmailTemplateVariable> templateSpecificVariables
	) {
		this.defaultEnabled = defaultEnabled;
		this.supportsLinkSettings = supportsLinkSettings;
		this.defaultUrlLifetimeSeconds = defaultUrlLifetimeSeconds;
		this.iconName = iconName;
		this.titleKey = titleKey;
		this.descriptionKey = descriptionKey;
		this.flowNoteKey = flowNoteKey;
		this.primaryPlaceholder = primaryPlaceholder;
		this.templateSpecificVariables = List.copyOf(templateSpecificVariables);
	}

	public boolean defaultEnabled() {
		return this.defaultEnabled;
	}

	public boolean supportsLinkSettings() {
		return this.supportsLinkSettings;
	}

	public Integer defaultUrlLifetimeSeconds() {
		return this.defaultUrlLifetimeSeconds;
	}

	public String iconName() {
		return this.iconName;
	}

	public String titleKey() {
		return this.titleKey;
	}

	public String descriptionKey() {
		return this.descriptionKey;
	}

	public String flowNoteKey() {
		return this.flowNoteKey;
	}

	public String primaryPlaceholder() {
		return this.primaryPlaceholder;
	}

	public List<EmailTemplateVariable> templateSpecificVariables() {
		return this.templateSpecificVariables;
	}

	public List<EmailTemplateVariable> allVariables() {
		List<EmailTemplateVariable> cached = this.allVariables;
		if (cached != null) {
			return cached;
		}
		List<EmailTemplateVariable> combined = new ArrayList<>(this.templateSpecificVariables.size() + COMMON_VARIABLES.size());
		combined.addAll(this.templateSpecificVariables);
		combined.addAll(COMMON_VARIABLES);
		cached = List.copyOf(combined);
		this.allVariables = cached;
		return cached;
	}

	public Set<String> allowedVariableNames() {
		Set<String> cached = this.allowedVariableNames;
		if (cached != null) {
			return cached;
		}
		Set<String> names = new LinkedHashSet<>();
		for (EmailTemplateVariable variable : allVariables()) {
			names.add(variable.name());
		}
		cached = Collections.unmodifiableSet(names);
		this.allowedVariableNames = cached;
		return cached;
	}

	public String slug() {
		return name().toLowerCase(Locale.ROOT).replace('_', '-');
	}

	public static Optional<EmailTemplateKey> parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return Optional.empty();
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
		for (EmailTemplateKey value : values()) {
			if (value.name().equals(normalized)) {
				return Optional.of(value);
			}
		}
		return Optional.empty();
	}

}
