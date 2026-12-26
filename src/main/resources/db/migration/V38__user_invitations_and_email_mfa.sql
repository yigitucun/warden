-- Warden v0.9.0: User invitations, Email MFA, and realm MFA policy.

CREATE TABLE user_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    email TEXT NOT NULL,
    token_hash CHAR(64) NOT NULL,
    client_id TEXT,
    inviter_user_id UUID,
    inviter_name VARCHAR(255),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_sent_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_user_invitations_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_invitations_client FOREIGN KEY (realm_id, client_id) REFERENCES oauth2_clients (realm_id, client_id) ON DELETE SET NULL (client_id),
    CONSTRAINT fk_user_invitations_inviter FOREIGN KEY (realm_id, inviter_user_id) REFERENCES users (realm_id, id) ON DELETE SET NULL (inviter_user_id),
    CONSTRAINT uq_user_invitations_token_hash UNIQUE (token_hash),
    CONSTRAINT uq_user_invitations_realm_id UNIQUE (realm_id, id)
);

CREATE INDEX idx_user_invitations_realm_email
    ON user_invitations (realm_id, email);

CREATE INDEX idx_user_invitations_realm_created
    ON user_invitations (realm_id, created_at DESC, id DESC);

CREATE INDEX idx_user_invitations_active_lookup
    ON user_invitations (realm_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

CREATE TABLE user_invitation_roles (
    invitation_id UUID NOT NULL,
    role_id UUID NOT NULL,
    realm_id UUID NOT NULL,
    PRIMARY KEY (invitation_id, role_id),
    CONSTRAINT fk_user_invitation_roles_invitation FOREIGN KEY (realm_id, invitation_id) REFERENCES user_invitations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_user_invitation_roles_role FOREIGN KEY (realm_id, role_id) REFERENCES roles (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_user_invitation_roles_realm_inv
    ON user_invitation_roles (realm_id, invitation_id);

ALTER TABLE realms
    ADD COLUMN email_mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN email_mfa_code_length INT NOT NULL DEFAULT 6,
    ADD COLUMN email_mfa_code_lifetime_minutes INT NOT NULL DEFAULT 5,
    ADD COLUMN mfa_policy VARCHAR(16) NOT NULL DEFAULT 'NEVER';

UPDATE realms
SET mfa_policy = 'ALWAYS'
WHERE mfa_required = TRUE;

ALTER TABLE realms
    ADD CONSTRAINT chk_realms_email_mfa_code_length CHECK (email_mfa_code_length BETWEEN 4 AND 10),
    ADD CONSTRAINT chk_realms_email_mfa_code_lifetime CHECK (email_mfa_code_lifetime_minutes BETWEEN 5 AND 60),
    ADD CONSTRAINT chk_realms_mfa_policy CHECK (mfa_policy IN ('NEVER', 'ALWAYS'));

ALTER TABLE users
    ADD COLUMN email_mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE email_mfa_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    code_hash CHAR(64) NOT NULL,
    salt VARCHAR(64) NOT NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    last_sent_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_email_mfa_challenges_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_email_mfa_challenges_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_email_mfa_attempts CHECK (attempt_count >= 0 AND max_attempts > 0)
);

CREATE INDEX idx_email_mfa_challenges_user_created
    ON email_mfa_challenges (user_id, created_at DESC);

CREATE INDEX idx_email_mfa_challenges_realm_user_active
    ON email_mfa_challenges (realm_id, user_id, created_at DESC)
    WHERE consumed_at IS NULL;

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
        'EMAIL_MFA_CODE'
    ));

-- Backfill factory defaults for USER_INVITATION and EMAIL_MFA_CODE across existing realms.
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
            'USER_INVITATION',
            TRUE,
            'You''re invited to join {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

You're invited to join {{ realm.name }}

{{ inviter.name }} invited you to create an account on {{ realm.name }}.
Assigned roles: {{ roles.name }}

Accept Invitation:
{{ url }}

This invitation link expires in {{ url_lifetime_minutes }} minutes.
If you were not expecting this invitation, you can safely ignore this email.$text$,
            604800
        ),
        (
            'EMAIL_MFA_CODE',
            TRUE,
            'Your verification code — {{ realm.name }}',
            $html$<!DOCTYPE html>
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
</html>$html$,
            $text$Warden — {{ realm.name }}

Your verification code

Hello {{ user.name }},

Enter the verification code below to complete signing in to {{ realm.name }}:

{{ code }}

This code expires in {{ code_lifetime_minutes }} minutes and can only be used once.

If you did not attempt to sign in, change your password immediately and contact {{ support_email }}.$text$,
            NULL::INT
        )
) AS t(template_key, enabled, subject, body_html, body_text, url_lifetime_seconds)
ON CONFLICT (realm_id, template_key) DO NOTHING;
