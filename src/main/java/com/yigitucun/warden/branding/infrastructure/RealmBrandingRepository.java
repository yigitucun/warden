package com.yigitucun.warden.branding.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.branding.domain.BrandingJsonCodec;
import com.yigitucun.warden.branding.domain.RealmBranding;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmBrandingRepository {

	private final JdbcClient jdbcClient;

	public RealmBrandingRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<RealmBranding> findByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT realm_id, display_name, logo_url, logo_dark_url, favicon_url,
				       primary_color_light, primary_color_dark, page_bg_light, page_bg_dark,
				       card_bg_light, card_bg_dark, border_radius, support_url, privacy_url,
				       terms_url, footer_text, theme_config::text AS theme_config,
				       text_overrides::text AS text_overrides, updated_at
				FROM realm_branding
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(RealmBrandingRepository::mapRow)
				.optional();
	}

	public RealmBranding save(RealmBranding branding) {
		String themeJson = BrandingJsonCodec.themeConfigToJson(branding.themeConfig());
		String textOverridesJson = BrandingJsonCodec.textOverridesToJson(branding.textOverrides());

		this.jdbcClient.sql("""
				INSERT INTO realm_branding (
				    realm_id, display_name, logo_url, logo_dark_url, favicon_url,
				    primary_color_light, primary_color_dark, page_bg_light, page_bg_dark,
				    card_bg_light, card_bg_dark, border_radius, support_url, privacy_url,
				    terms_url, footer_text, theme_config, text_overrides, updated_at
				)
				VALUES (
				    :realmId, :displayName, :logoUrl, :logoDarkUrl, :faviconUrl,
				    :primaryColorLight, :primaryColorDark, :pageBgLight, :pageBgDark,
				    :cardBgLight, :cardBgDark, :borderRadius, :supportUrl, :privacyUrl,
				    :termsUrl, :footerText, CAST(:themeConfig AS jsonb), CAST(:textOverrides AS jsonb), :updatedAt
				)
				ON CONFLICT (realm_id) DO UPDATE SET
				    display_name = EXCLUDED.display_name,
				    logo_url = EXCLUDED.logo_url,
				    logo_dark_url = EXCLUDED.logo_dark_url,
				    favicon_url = EXCLUDED.favicon_url,
				    primary_color_light = EXCLUDED.primary_color_light,
				    primary_color_dark = EXCLUDED.primary_color_dark,
				    page_bg_light = EXCLUDED.page_bg_light,
				    page_bg_dark = EXCLUDED.page_bg_dark,
				    card_bg_light = EXCLUDED.card_bg_light,
				    card_bg_dark = EXCLUDED.card_bg_dark,
				    border_radius = EXCLUDED.border_radius,
				    support_url = EXCLUDED.support_url,
				    privacy_url = EXCLUDED.privacy_url,
				    terms_url = EXCLUDED.terms_url,
				    footer_text = EXCLUDED.footer_text,
				    theme_config = EXCLUDED.theme_config,
				    text_overrides = EXCLUDED.text_overrides,
				    updated_at = EXCLUDED.updated_at
				""")
				.param("realmId", branding.realmId())
				.param("displayName", branding.displayName())
				.param("logoUrl", branding.logoUrl())
				.param("logoDarkUrl", branding.logoDarkUrl())
				.param("faviconUrl", branding.faviconUrl())
				.param("primaryColorLight", branding.primaryColorLight())
				.param("primaryColorDark", branding.primaryColorDark())
				.param("pageBgLight", branding.pageBgLight())
				.param("pageBgDark", branding.pageBgDark())
				.param("cardBgLight", branding.cardBgLight())
				.param("cardBgDark", branding.cardBgDark())
				.param("borderRadius", branding.borderRadius())
				.param("supportUrl", branding.supportUrl())
				.param("privacyUrl", branding.privacyUrl())
				.param("termsUrl", branding.termsUrl())
				.param("footerText", branding.footerText())
				.param("themeConfig", themeJson)
				.param("textOverrides", textOverridesJson)
				.param("updatedAt", Timestamp.from(branding.updatedAt()))
				.update();
		return branding;
	}

	public void deleteByRealmId(UUID realmId) {
		this.jdbcClient.sql("DELETE FROM realm_branding WHERE realm_id = :realmId")
				.param("realmId", realmId)
				.update();
	}

	private static RealmBranding mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp updatedAt = rs.getTimestamp("updated_at");
		return new RealmBranding(
				rs.getObject("realm_id", UUID.class),
				rs.getString("display_name"),
				rs.getString("logo_url"),
				rs.getString("logo_dark_url"),
				rs.getString("favicon_url"),
				rs.getString("primary_color_light"),
				rs.getString("primary_color_dark"),
				rs.getString("page_bg_light"),
				rs.getString("page_bg_dark"),
				rs.getString("card_bg_light"),
				rs.getString("card_bg_dark"),
				rs.getString("border_radius"),
				rs.getString("support_url"),
				rs.getString("privacy_url"),
				rs.getString("terms_url"),
				rs.getString("footer_text"),
				BrandingJsonCodec.themeConfigFromJson(rs.getString("theme_config")),
				BrandingJsonCodec.textOverridesFromJson(rs.getString("text_overrides")),
				updatedAt != null ? updatedAt.toInstant() : Instant.EPOCH
		);
	}

}
