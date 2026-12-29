package com.yigitucun.warden.email.domain;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/**
 * Bundled factory-default templates matching {@code V31__create_email_templates.sql}.
 */
public final class DefaultEmailTemplates {

	private DefaultEmailTemplates() {
	}

	public static List<RealmEmailTemplate> allDefaultsFor(UUID realmId, Instant now) {
		return Arrays.stream(EmailTemplateKey.values())
				.map(key -> defaultFor(realmId, key, now))
				.toList();
	}

	public static RealmEmailTemplate defaultFor(UUID realmId, EmailTemplateKey key, Instant now) {
		return switch (key) {
			case VERIFICATION_EMAIL -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Verify your email address — {{ realm.name }}",
					VERIFICATION_HTML,
					VERIFICATION_TEXT,
					null,
					key.defaultUrlLifetimeSeconds(),
					now
			);
			case PASSWORD_RESET -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Reset your password — {{ realm.name }}",
					PASSWORD_RESET_HTML,
					PASSWORD_RESET_TEXT,
					null,
					key.defaultUrlLifetimeSeconds(),
					now
			);
			case WELCOME_EMAIL -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Welcome to {{ realm.name }}",
					WELCOME_HTML,
					WELCOME_TEXT,
					null,
					null,
					now
			);
			case BLOCKED_ACCOUNT -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Security alert: account temporarily locked — {{ realm.name }}",
					BLOCKED_ACCOUNT_HTML,
					BLOCKED_ACCOUNT_TEXT,
					null,
					null,
					now
			);
			case PASSWORD_BREACH_ALERT -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Security alert: compromised password detected — {{ realm.name }}",
					PASSWORD_BREACH_ALERT_HTML,
					PASSWORD_BREACH_ALERT_TEXT,
					null,
					null,
					now
			);
			case USER_INVITATION -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"You're invited to join {{ realm.name }}",
					USER_INVITATION_HTML,
					USER_INVITATION_TEXT,
					null,
					key.defaultUrlLifetimeSeconds(),
					now
			);
			case EMAIL_MFA_CODE -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Your verification code — {{ realm.name }}",
					EMAIL_MFA_CODE_HTML,
					EMAIL_MFA_CODE_TEXT,
					null,
					null,
					now
			);
			case PASSWORDLESS_EMAIL_OTP -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Your sign-in code — {{ realm.name }}",
					PASSWORDLESS_EMAIL_OTP_HTML,
					PASSWORDLESS_EMAIL_OTP_TEXT,
					null,
					null,
					now
			);
			case PASSWORDLESS_MAGIC_LINK -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Your sign-in link — {{ realm.name }}",
					PASSWORDLESS_MAGIC_LINK_HTML,
					PASSWORDLESS_MAGIC_LINK_TEXT,
					null,
					key.defaultUrlLifetimeSeconds(),
					now
			);
			case EMAIL_VERIFICATION_CODE -> new RealmEmailTemplate(
					realmId,
					key,
					key.defaultEnabled(),
					"",
					"Verify your email code — {{ realm.name }}",
					EMAIL_VERIFICATION_CODE_HTML,
					EMAIL_VERIFICATION_CODE_TEXT,
					null,
					null,
					now
			);
		};
	}

	private static final String VERIFICATION_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Verify your email address</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Verify your email address</h1>
			            <p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }},</p>
			            <p style="margin:0;font-size:14px;line-height:1.6;color:#3f3f46;">Confirm your email address for <strong>{{ realm.name }}</strong> to finish setting up your account.</p>
			            <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 20px 0;">
			              <tr>
			                <td>
			                  <a href="{{ url }}" style="display:inline-block;background-color:#18181b;color:#ffffff;font-size:14px;font-weight:600;line-height:1;text-decoration:none;padding:12px 22px;border-radius:8px;">Verify email</a>
			                </td>
			              </tr>
			            </table>
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">If the button does not work, copy and paste this link into your browser:</p>
			            <p style="margin:0;padding:10px 12px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;font-size:12px;line-height:1.5;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;">
			              <a href="{{ url }}" style="color:#3f3f46;text-decoration:none;">{{ url }}</a>
			            </p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">This link expires in {{ url_lifetime_minutes }} minutes.</p>
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you did not request this email, you can safely ignore it.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String VERIFICATION_TEXT = """
			Warden — {{ realm.name }}

			Verify your email address

			Hello {{ user.name }},

			Confirm your email address for {{ realm.name }} to finish setting up your account.

			Verify email:
			{{ url }}

			This link expires in {{ url_lifetime_minutes }} minutes.
			If you did not request this email, you can safely ignore it.""";

	private static final String PASSWORD_RESET_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Reset your password</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Reset your password</h1>
			            <p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }},</p>
			            <p style="margin:0;font-size:14px;line-height:1.6;color:#3f3f46;">We received a request to reset the password for your <strong>{{ realm.name }}</strong> account.</p>
			            <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 20px 0;">
			              <tr>
			                <td>
			                  <a href="{{ url }}" style="display:inline-block;background-color:#18181b;color:#ffffff;font-size:14px;font-weight:600;line-height:1;text-decoration:none;padding:12px 22px;border-radius:8px;">Reset password</a>
			                </td>
			              </tr>
			            </table>
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">If the button does not work, copy and paste this link into your browser:</p>
			            <p style="margin:0;padding:10px 12px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;font-size:12px;line-height:1.5;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;">
			              <a href="{{ url }}" style="color:#3f3f46;text-decoration:none;">{{ url }}</a>
			            </p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">This link expires in {{ url_lifetime_minutes }} minutes.</p>
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you did not request a password reset, you can safely ignore this email.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String PASSWORD_RESET_TEXT = """
			Warden — {{ realm.name }}

			Reset your password

			Hello {{ user.name }},

			We received a request to reset the password for your {{ realm.name }} account.

			Reset password:
			{{ url }}

			This link expires in {{ url_lifetime_minutes }} minutes.
			If you did not request a password reset, you can safely ignore this email.""";

	private static final String WELCOME_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Welcome</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Welcome to {{ realm.name }}</h1>
			            <p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }},</p>
			            <p style="margin:0;font-size:14px;line-height:1.6;color:#3f3f46;">Your account (<strong>{{ user.username }}</strong>) is ready to use. You can sign in at any time using the button below.</p>
			            <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 0 0;">
			              <tr>
			                <td>
			                  <a href="{{ login_url }}" style="display:inline-block;background-color:#18181b;color:#ffffff;font-size:14px;font-weight:600;line-height:1;text-decoration:none;padding:12px 22px;border-radius:8px;">Sign in</a>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you need help, contact {{ support_email }}.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String WELCOME_TEXT = """
			Warden — {{ realm.name }}

			Welcome to {{ realm.name }}

			Hello {{ user.name }},

			Your account ({{ user.username }}) is ready to use.

			Sign in:
			{{ login_url }}

			If you need help, contact {{ support_email }}.""";

	private static final String BLOCKED_ACCOUNT_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Account temporarily locked</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Your account was temporarily locked</h1>
			            <p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }},</p>
			            <p style="margin:0 0 16px 0;font-size:14px;line-height:1.6;color:#3f3f46;">We detected repeated failed sign-in attempts on your <strong>{{ realm.name }}</strong> account and temporarily locked sign-ins to protect it.</p>
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;">
			              <tr>
			                <td style="padding:12px 16px;font-size:13px;line-height:1.6;color:#3f3f46;">
			                  <div><strong>Lockout duration:</strong> {{ lockout_duration_minutes }} minutes</div>
			                  <div><strong>Source IP:</strong> {{ source_ip }}</div>
			                  <div><strong>Time (UTC):</strong> {{ occurred_at }}</div>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If this was not you, consider resetting your password or contacting {{ support_email }}.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String BLOCKED_ACCOUNT_TEXT = """
			Warden — {{ realm.name }}

			Your account was temporarily locked

			Hello {{ user.name }},

			We detected repeated failed sign-in attempts on your {{ realm.name }} account and temporarily locked sign-ins to protect it.

			Lockout duration: {{ lockout_duration_minutes }} minutes
			Source IP: {{ source_ip }}
			Time (UTC): {{ occurred_at }}

			If this was not you, consider resetting your password or contacting {{ support_email }}.""";

	private static final String PASSWORD_BREACH_ALERT_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Compromised password alert</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Compromised password detected</h1>
			            <p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }},</p>
			            <p style="margin:0 0 16px 0;font-size:14px;line-height:1.6;color:#3f3f46;">A password submitted for your <strong>{{ realm.name }}</strong> account appeared in a known public data breach.</p>
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;">
			              <tr>
			                <td style="padding:12px 16px;font-size:13px;line-height:1.6;color:#3f3f46;">
			                  <div><strong>Flow:</strong> {{ flow_name }}</div>
			                  <div><strong>Time (UTC):</strong> {{ occurred_at }}</div>
			                </td>
			              </tr>
			            </table>
			            <p style="margin:16px 0 0 0;font-size:14px;line-height:1.6;color:#3f3f46;">Please choose a unique password that you do not reuse across other services.</p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">Need help? Visit <a href="{{ support_url }}" style="color:#3f3f46;text-decoration:underline;">Support</a> or contact {{ support_email }}.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String PASSWORD_BREACH_ALERT_TEXT = """
			Warden — {{ realm.name }}

			Compromised password detected

			Hello {{ user.name }},

			A password submitted for your {{ realm.name }} account appeared in a known public data breach.

			Flow: {{ flow_name }}
			Time (UTC): {{ occurred_at }}

			Please choose a unique password that you do not reuse across other services.
			Need help? Visit {{ support_url }} or contact {{ support_email }}.""";

	private static final String USER_INVITATION_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>You're invited</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">You're invited to join {{ realm.name }}</h1>
			            <p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;"><strong>{{ inviter.name }}</strong> invited you to create an account on <strong>{{ realm.name }}</strong>.</p>
			            <p style="margin:0 0 8px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Organization: <strong>{{ organization.display_name }}</strong></p>
			            <p style="margin:0;font-size:14px;line-height:1.6;color:#3f3f46;">Assigned roles: <strong>{{ roles.name }}</strong></p>
			            <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 20px 0;">
			              <tr>
			                <td>
			                  <a href="{{ url }}" style="display:inline-block;background-color:#18181b;color:#ffffff;font-size:14px;font-weight:600;line-height:1;text-decoration:none;padding:12px 22px;border-radius:8px;">Accept Invitation</a>
			                </td>
			              </tr>
			            </table>
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">If the button does not work, copy and paste this link into your browser:</p>
			            <p style="margin:0;padding:10px 12px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;font-size:12px;line-height:1.5;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;">
			              <a href="{{ url }}" style="color:#3f3f46;text-decoration:none;">{{ url }}</a>
			            </p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">This invitation link expires in {{ url_lifetime_minutes }} minutes.</p>
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you were not expecting this invitation, you can safely ignore this email.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String USER_INVITATION_TEXT = """
			Warden — {{ realm.name }}

			You're invited to join {{ realm.name }}

			{{ inviter.name }} invited you to create an account on {{ realm.name }}.
			Organization: {{ organization.display_name }}
			Assigned roles: {{ roles.name }}

			Accept Invitation:
			{{ url }}

			This invitation link expires in {{ url_lifetime_minutes }} minutes.
			If you were not expecting this invitation, you can safely ignore this email.""";

	private static final String EMAIL_MFA_CODE_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Your verification code</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Your verification code</h1>
			            <p style="margin:0 0 20px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }}, enter the verification code below to complete signing in to <strong>{{ realm.name }}</strong>.</p>
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px 0;">
			              <tr>
			                <td align="center" style="padding:18px 24px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:10px;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:0.25em;color:#18181b;">
			                  {{ code }}
			                </td>
			              </tr>
			            </table>
			            <p style="margin:0;font-size:13px;line-height:1.6;color:#52525b;">This code expires in <strong>{{ code_lifetime_minutes }} minutes</strong> and can only be used once.</p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you did not attempt to sign in, change your password immediately and contact {{ support_email }}.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String EMAIL_MFA_CODE_TEXT = """
			Warden — {{ realm.name }}

			Your verification code

			Hello {{ user.name }},

			Enter the verification code below to complete signing in to {{ realm.name }}:

			{{ code }}

			This code expires in {{ code_lifetime_minutes }} minutes and can only be used once.

			If you did not attempt to sign in, change your password immediately and contact {{ support_email }}.""";

	private static final String PASSWORDLESS_EMAIL_OTP_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Your sign-in code</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Your sign-in code</h1>
			            <p style="margin:0 0 20px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }}, enter the one-time code below to sign in to <strong>{{ realm.name }}</strong>.</p>
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px 0;">
			              <tr>
			                <td align="center" style="padding:18px 24px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:10px;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:0.25em;color:#18181b;">
			                  {{ code }}
			                </td>
			              </tr>
			            </table>
			            <p style="margin:0;font-size:13px;line-height:1.6;color:#52525b;">This code expires in <strong>{{ code_lifetime_minutes }} minutes</strong> and can only be used once.</p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you did not request this code, you can safely ignore this email.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String PASSWORDLESS_EMAIL_OTP_TEXT = """
			Warden — {{ realm.name }}

			Your sign-in code

			Hello {{ user.name }},

			Enter the one-time code below to sign in to {{ realm.name }}:

			{{ code }}

			This code expires in {{ code_lifetime_minutes }} minutes and can only be used once.

			If you did not request this code, you can safely ignore this email.""";

	private static final String PASSWORDLESS_MAGIC_LINK_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Sign in to your account</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Sign in to {{ realm.name }}</h1>
			            <p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }},</p>
			            <p style="margin:0;font-size:14px;line-height:1.6;color:#3f3f46;">Use the single-use link below to sign in to your <strong>{{ realm.name }}</strong> account.</p>
			            <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 20px 0;">
			              <tr>
			                <td>
			                  <a href="{{ url }}" style="display:inline-block;background-color:#18181b;color:#ffffff;font-size:14px;font-weight:600;line-height:1;text-decoration:none;padding:12px 22px;border-radius:8px;">Sign in</a>
			                </td>
			              </tr>
			            </table>
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">If the button does not work, copy and paste this link into your browser:</p>
			            <p style="margin:0;padding:10px 12px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;font-size:12px;line-height:1.5;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;">
			              <a href="{{ url }}" style="color:#3f3f46;text-decoration:none;">{{ url }}</a>
			            </p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;">This link expires in {{ url_lifetime_minutes }} minutes and can only be used once.</p>
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you did not request this email, you can safely ignore it.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String PASSWORDLESS_MAGIC_LINK_TEXT = """
			Warden — {{ realm.name }}

			Sign in to {{ realm.name }}

			Hello {{ user.name }},

			Use the single-use link below to sign in to your {{ realm.name }} account:

			{{ url }}

			This link expires in {{ url_lifetime_minutes }} minutes and can only be used once.

			If you did not request this email, you can safely ignore this email.""";

	private static final String EMAIL_VERIFICATION_CODE_HTML = """
			<!DOCTYPE html>
			<html lang="en">
			<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width,initial-scale=1.0">
			<meta name="color-scheme" content="light dark">
			<meta name="supported-color-schemes" content="light dark">
			<title>Verify your email address</title>
			</head>
			<body style="margin:0;padding:0;background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;-webkit-font-smoothing:antialiased;">
			<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;">
			  <tr>
			    <td align="center">
			      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;">
			        <tr>
			          <td style="padding:24px 32px 20px 32px;border-bottom:1px solid #e4e4e7;">
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
			              <tr>
			                <td style="font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;">Warden</td>
			                <td align="right">
			                  <span style="display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;">{{ realm.name }}</span>
			                </td>
			              </tr>
			            </table>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:28px 32px;">
			            <h1 style="margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;">Verify your email address</h1>
			            <p style="margin:0 0 20px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Hello {{ user.name }}, enter the verification code below to confirm your email address for <strong>{{ realm.name }}</strong>.</p>
			            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px 0;">
			              <tr>
			                <td align="center" style="padding:18px 24px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:10px;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:0.25em;color:#18181b;">
			                  {{ code }}
			                </td>
			              </tr>
			            </table>
			            <p style="margin:0;font-size:13px;line-height:1.6;color:#52525b;">This code expires in <strong>{{ code_lifetime_minutes }} minutes</strong> and can only be used once.</p>
			          </td>
			        </tr>
			        <tr>
			          <td style="padding:20px 32px 24px 32px;border-top:1px solid #e4e4e7;">
			            <p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you did not create an account, you can safely ignore this email.</p>
			          </td>
			        </tr>
			      </table>
			    </td>
			  </tr>
			</table>
			</body>
			</html>""";

	private static final String EMAIL_VERIFICATION_CODE_TEXT = """
			Warden — {{ realm.name }}

			Verify your email address

			Hello {{ user.name }},

			Enter the verification code below to confirm your email address for {{ realm.name }}:

			{{ code }}

			This code expires in {{ code_lifetime_minutes }} minutes and can only be used once.

			If you did not create an account, you can safely ignore this email.""";

}
