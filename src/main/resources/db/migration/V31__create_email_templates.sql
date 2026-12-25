-- Warden v0.7.0 Phase 3: Realm-scoped transactional & security email templates.

CREATE TABLE realm_email_templates (
    realm_id UUID NOT NULL,
    template_key VARCHAR(48) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    from_address VARCHAR(255) NOT NULL DEFAULT '',
    subject VARCHAR(255) NOT NULL,
    body_html TEXT NOT NULL,
    body_text TEXT NOT NULL DEFAULT '',
    redirect_url VARCHAR(512),
    url_lifetime_seconds INT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (realm_id, template_key),
    CONSTRAINT fk_realm_email_templates_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT chk_ret_template_key CHECK (template_key IN (
        'VERIFICATION_EMAIL',
        'PASSWORD_RESET',
        'WELCOME_EMAIL',
        'BLOCKED_ACCOUNT',
        'PASSWORD_BREACH_ALERT'
    )),
    CONSTRAINT chk_ret_url_lifetime_seconds CHECK (
        url_lifetime_seconds IS NULL OR (url_lifetime_seconds >= 60 AND url_lifetime_seconds <= 604800)
    )
);

CREATE INDEX idx_realm_email_templates_realm
    ON realm_email_templates (realm_id);

-- Backfill factory defaults for all existing realms.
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
            'VERIFICATION_EMAIL',
            TRUE,
            'Verify your email address — {{ realm.name }}',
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Verify your email address

Hello {{ user.name }},

Confirm your email address for {{ realm.name }} to finish setting up your account.

Verify email:
{{ url }}

This link expires in {{ url_lifetime_minutes }} minutes.
If you did not request this email, you can safely ignore it.$text$,
            86400
        ),
        (
            'PASSWORD_RESET',
            TRUE,
            'Reset your password — {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Reset your password

Hello {{ user.name }},

We received a request to reset the password for your {{ realm.name }} account.

Reset password:
{{ url }}

This link expires in {{ url_lifetime_minutes }} minutes.
If you did not request a password reset, you can safely ignore this email.$text$,
            1800
        ),
        (
            'WELCOME_EMAIL',
            FALSE,
            'Welcome to {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Welcome to {{ realm.name }}

Hello {{ user.name }},

Your account ({{ user.username }}) is ready to use.

Sign in:
{{ login_url }}

If you need help, contact {{ support_email }}.$text$,
            NULL::INT
        ),
        (
            'BLOCKED_ACCOUNT',
            FALSE,
            'Security alert: account temporarily locked — {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Your account was temporarily locked

Hello {{ user.name }},

We detected repeated failed sign-in attempts on your {{ realm.name }} account and temporarily locked sign-ins to protect it.

Lockout duration: {{ lockout_duration_minutes }} minutes
Source IP: {{ source_ip }}
Time (UTC): {{ occurred_at }}

If this was not you, consider resetting your password or contacting {{ support_email }}.$text$,
            NULL::INT
        ),
        (
            'PASSWORD_BREACH_ALERT',
            FALSE,
            'Security alert: compromised password detected — {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Compromised password detected

Hello {{ user.name }},

A password submitted for your {{ realm.name }} account appeared in a known public data breach.

Flow: {{ flow_name }}
Time (UTC): {{ occurred_at }}

Please choose a unique password that you do not reuse across other services.
Need help? Visit {{ support_url }} or contact {{ support_email }}.$text$,
            NULL::INT
        )
) AS t(template_key, enabled, subject, body_html, body_text, url_lifetime_seconds)
ON CONFLICT (realm_id, template_key) DO NOTHING;
