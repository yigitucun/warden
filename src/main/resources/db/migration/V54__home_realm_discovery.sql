-- Warden v1.5.0: Home Realm Discovery (Identifier-First Login & Org SSO Routing)

ALTER TABLE realms
    ADD COLUMN home_realm_discovery_enabled BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_org_domains_realm_lower_domain_verified
    ON organization_domains (realm_id, LOWER(domain))
    WHERE status = 'VERIFIED';
