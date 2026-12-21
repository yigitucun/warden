CREATE TABLE realm_webhooks (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    target_url TEXT NOT NULL,
    secret_encrypted TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    event_types TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_realm_webhooks_realm_id_id UNIQUE (realm_id, id)
);

CREATE INDEX idx_realm_webhooks_realm_id ON realm_webhooks (realm_id);
CREATE INDEX idx_realm_webhooks_realm_enabled ON realm_webhooks (realm_id) WHERE enabled = TRUE;

CREATE TABLE webhook_deliveries (
    id UUID PRIMARY KEY,
    webhook_id UUID NOT NULL,
    realm_id UUID NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    event_id UUID NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    status TEXT NOT NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    last_http_status INT,
    last_error TEXT,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_webhook_deliveries_webhook FOREIGN KEY (realm_id, webhook_id) REFERENCES realm_webhooks (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_webhook_deliveries_status CHECK (status IN ('PENDING', 'SUCCEEDED', 'FAILED', 'DEAD'))
);

CREATE INDEX idx_webhook_deliveries_realm_created ON webhook_deliveries (realm_id, created_at DESC);
CREATE INDEX idx_webhook_deliveries_webhook_created ON webhook_deliveries (webhook_id, created_at DESC);
CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries (status, next_attempt_at) WHERE status IN ('PENDING', 'FAILED');
