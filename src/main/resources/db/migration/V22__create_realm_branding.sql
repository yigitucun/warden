CREATE TABLE realm_branding (
    realm_id UUID PRIMARY KEY,
    display_name VARCHAR(120),
    logo_url TEXT,
    logo_dark_url TEXT,
    favicon_url TEXT,
    primary_color_light VARCHAR(7),
    primary_color_dark VARCHAR(7),
    page_bg_light VARCHAR(7),
    page_bg_dark VARCHAR(7),
    card_bg_light VARCHAR(7),
    card_bg_dark VARCHAR(7),
    border_radius VARCHAR(16),
    support_url TEXT,
    privacy_url TEXT,
    terms_url TEXT,
    footer_text VARCHAR(200),
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_realm_branding_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT chk_realm_branding_border_radius CHECK (
        border_radius IS NULL OR border_radius IN ('sharp', 'sm', 'md', 'lg', 'xl')
    ),
    CONSTRAINT chk_realm_branding_primary_color_light CHECK (
        primary_color_light IS NULL OR primary_color_light ~ '^#[0-9a-fA-F]{6}$'
    ),
    CONSTRAINT chk_realm_branding_primary_color_dark CHECK (
        primary_color_dark IS NULL OR primary_color_dark ~ '^#[0-9a-fA-F]{6}$'
    ),
    CONSTRAINT chk_realm_branding_page_bg_light CHECK (
        page_bg_light IS NULL OR page_bg_light ~ '^#[0-9a-fA-F]{6}$'
    ),
    CONSTRAINT chk_realm_branding_page_bg_dark CHECK (
        page_bg_dark IS NULL OR page_bg_dark ~ '^#[0-9a-fA-F]{6}$'
    ),
    CONSTRAINT chk_realm_branding_card_bg_light CHECK (
        card_bg_light IS NULL OR card_bg_light ~ '^#[0-9a-fA-F]{6}$'
    ),
    CONSTRAINT chk_realm_branding_card_bg_dark CHECK (
        card_bg_dark IS NULL OR card_bg_dark ~ '^#[0-9a-fA-F]{6}$'
    )
);
