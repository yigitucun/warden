-- Warden v1.2.0 Slice 3: Passwordless email login (OTP & Magic Link) and email verification modes.

ALTER TABLE realms
    ADD COLUMN email_verification_link_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN email_verification_code_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN passwordless_email_otp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN passwordless_magic_link_enabled BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE realms
    ADD CONSTRAINT chk_realms_email_verification_method
        CHECK (NOT email_verification_required OR email_verification_link_enabled OR email_verification_code_enabled);

CREATE TABLE passwordless_login_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    purpose VARCHAR(32) NOT NULL,
    secret_hash CHAR(64) NOT NULL,
    salt VARCHAR(64),
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    last_sent_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_plc_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_plc_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_plc_purpose CHECK (purpose IN ('LOGIN_EMAIL_OTP', 'LOGIN_MAGIC_LINK', 'EMAIL_VERIFICATION_CODE')),
    CONSTRAINT chk_plc_attempts CHECK (attempt_count >= 0 AND max_attempts > 0)
);

CREATE UNIQUE INDEX uq_plc_magic_link_hash
    ON passwordless_login_challenges (secret_hash)
    WHERE purpose = 'LOGIN_MAGIC_LINK';

CREATE INDEX idx_plc_realm_user_purpose_active
    ON passwordless_login_challenges (realm_id, user_id, purpose, created_at DESC)
    WHERE consumed_at IS NULL;

CREATE INDEX idx_plc_realm_user_purpose_created
    ON passwordless_login_challenges (realm_id, user_id, purpose, created_at DESC);

CREATE INDEX idx_plc_expires_at
    ON passwordless_login_challenges (expires_at);

CREATE INDEX idx_plc_consumed_at
    ON passwordless_login_challenges (consumed_at)
    WHERE consumed_at IS NOT NULL;

ALTER TABLE realm_email_templates
    DROP CONSTRAINT chk_ret_template_key;

ALTER TABLE realm_email_templates
    ADD CONSTRAINT chk_ret_template_key CHECK (template_key IN (
        'VERIFICATION_EMAIL',
        'PASSWORD_RESET',
        'WELCOME_EMAIL',
        'BLOCKED_ACCOUNT',
        'PASSWORD_BREACH_ALERT',
        'USER_INVITATION',
        'EMAIL_MFA_CODE',
        'PASSWORDLESS_EMAIL_OTP',
        'PASSWORDLESS_MAGIC_LINK',
        'EMAIL_VERIFICATION_CODE'
    ));

-- Backfill factory defaults for PASSWORDLESS_EMAIL_OTP, PASSWORDLESS_MAGIC_LINK, and EMAIL_VERIFICATION_CODE.
INSERT INTO realm_email_templates (
    realm_id,
    template_key,
    enabled,
    from_address,
    subject,
    body_html,
    body_text,
    redirect_url,
    url_lifetime_seconds,
    updated_at
)
SELECT
    r.id,
    t.template_key,
    t.enabled,
    '',
    t.subject,
    t.body_html,
    t.body_text,
    NULL,
    t.url_lifetime_seconds,
    now()
FROM realms r
CROSS JOIN (
    VALUES
        (
            'PASSWORDLESS_EMAIL_OTP',
            TRUE,
            'Your sign-in code — {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Your sign-in code

Hello {{ user.name }},

Enter the one-time code below to sign in to {{ realm.name }}:

{{ code }}

This code expires in {{ code_lifetime_minutes }} minutes and can only be used once.

If you did not request this code, you can safely ignore this email.$text$,
            NULL::INT
        ),
        (
            'PASSWORDLESS_MAGIC_LINK',
            TRUE,
            'Your sign-in link — {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Sign in to {{ realm.name }}

Hello {{ user.name }},

Use the single-use link below to sign in to your {{ realm.name }} account:

{{ url }}

This link expires in {{ url_lifetime_minutes }} minutes and can only be used once.

If you did not request this email, you can safely ignore it.$text$,
            900
        ),
        (
            'EMAIL_VERIFICATION_CODE',
            TRUE,
            'Verify your email code — {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Verify your email address

Hello {{ user.name }},

Enter the verification code below to confirm your email address for {{ realm.name }}:

{{ code }}

This code expires in {{ code_lifetime_minutes }} minutes and can only be used once.

If you did not create an account, you can safely ignore this email.$text$,
            NULL::INT
        )
) AS t(template_key, enabled, subject, body_html, body_text, url_lifetime_seconds)
ON CONFLICT (realm_id, template_key) DO NOTHING;
