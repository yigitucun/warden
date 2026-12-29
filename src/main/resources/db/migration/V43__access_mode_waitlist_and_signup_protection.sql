-- Warden v1.2.0 Slice 2: Access mode, waitlist, allowlist/blocklist, and signup abuse protection.

ALTER TABLE realms
    ADD COLUMN access_mode VARCHAR(24) NOT NULL DEFAULT 'INVITE_ONLY',
    ADD COLUMN allowlist_enabled BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE realms
SET access_mode = CASE WHEN registration_enabled = TRUE THEN 'OPEN' ELSE 'INVITE_ONLY' END;

ALTER TABLE realms
    ADD CONSTRAINT chk_realms_access_mode
        CHECK (access_mode IN ('OPEN', 'INVITE_ONLY', 'WAITLIST'));

CREATE TABLE realm_waitlist_entries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    email TEXT NOT NULL,
    display_name VARCHAR(255),
    note TEXT,
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING',
    reviewed_by UUID,
    reviewed_by_name VARCHAR(255),
    reviewed_at TIMESTAMPTZ,
    invitation_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_waitlist_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_waitlist_reviewer FOREIGN KEY (realm_id, reviewed_by)
        REFERENCES users (realm_id, id) ON DELETE SET NULL (reviewed_by),
    CONSTRAINT fk_waitlist_invitation FOREIGN KEY (realm_id, invitation_id)
        REFERENCES user_invitations (realm_id, id) ON DELETE SET NULL (invitation_id),
    CONSTRAINT uq_waitlist_realm_email UNIQUE (realm_id, email),
    CONSTRAINT chk_waitlist_status CHECK (status IN ('PENDING', 'APPROVED', 'INVITED', 'REJECTED'))
);

CREATE INDEX idx_waitlist_realm_status_created
    ON realm_waitlist_entries (realm_id, status, created_at DESC, id DESC);

CREATE INDEX idx_waitlist_realm_created
    ON realm_waitlist_entries (realm_id, created_at DESC, id DESC);

CREATE INDEX idx_waitlist_invitation
    ON realm_waitlist_entries (realm_id, invitation_id)
    WHERE invitation_id IS NOT NULL;

CREATE TABLE realm_access_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    rule_type VARCHAR(16) NOT NULL,
    match_type VARCHAR(16) NOT NULL,
    value TEXT NOT NULL,
    reason VARCHAR(500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_access_rules_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT uq_access_rules_unique UNIQUE (realm_id, rule_type, match_type, value),
    CONSTRAINT chk_access_rules_rule_type CHECK (rule_type IN ('ALLOW', 'BLOCK')),
    CONSTRAINT chk_access_rules_match_type CHECK (match_type IN ('EMAIL', 'DOMAIN'))
);

CREATE INDEX idx_access_rules_realm_type
    ON realm_access_rules (realm_id, rule_type, match_type, created_at DESC);

ALTER TABLE realm_attack_protection
    ADD COLUMN block_disposable_emails BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN block_email_subaddresses BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN prevent_user_enumeration BOOLEAN NOT NULL DEFAULT FALSE;
