-- Warden v0.7.0 Phase 2: Security Center indexes for alert history listing,
-- top source IP aggregation, and paginated blocked IP queries.

CREATE INDEX idx_security_alerts_realm_last_seen
    ON security_alerts (realm_id, last_seen_at DESC);

CREATE INDEX idx_security_alerts_realm_source_ip_last_seen
    ON security_alerts (realm_id, last_seen_at DESC, source_ip)
    WHERE source_ip IS NOT NULL;

CREATE INDEX idx_security_ip_blocks_realm_created_at
    ON security_ip_blocks (realm_id, created_at DESC);
