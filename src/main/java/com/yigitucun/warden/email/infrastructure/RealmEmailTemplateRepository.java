package com.yigitucun.warden.email.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmEmailTemplateRepository {

	private final JdbcClient jdbcClient;

	public RealmEmailTemplateRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<RealmEmailTemplate> findByRealmIdAndTemplateKey(UUID realmId, EmailTemplateKey templateKey) {
		return this.jdbcClient.sql("""
				SELECT realm_id, template_key, enabled, from_address, subject,
				       body_html, body_text, redirect_url, url_lifetime_seconds, updated_at
				FROM realm_email_templates
				WHERE realm_id = :realmId AND template_key = :templateKey
				""")
				.param("realmId", realmId)
				.param("templateKey", templateKey.name())
				.query(RealmEmailTemplateRepository::mapRow)
				.optional();
	}

	public List<RealmEmailTemplate> findAllByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT realm_id, template_key, enabled, from_address, subject,
				       body_html, body_text, redirect_url, url_lifetime_seconds, updated_at
				FROM realm_email_templates
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(RealmEmailTemplateRepository::mapRow)
				.list();
	}

	public RealmEmailTemplate save(RealmEmailTemplate template) {
		this.jdbcClient.sql("""
				INSERT INTO realm_email_templates (
				    realm_id, template_key, enabled, from_address, subject,
				    body_html, body_text, redirect_url, url_lifetime_seconds, updated_at
				)
				VALUES (
				    :realmId, :templateKey, :enabled, :fromAddress, :subject,
				    :bodyHtml, :bodyText, :redirectUrl, :urlLifetimeSeconds, :updatedAt
				)
				ON CONFLICT (realm_id, template_key) DO UPDATE SET
				    enabled = EXCLUDED.enabled,
				    from_address = EXCLUDED.from_address,
				    subject = EXCLUDED.subject,
				    body_html = EXCLUDED.body_html,
				    body_text = EXCLUDED.body_text,
				    redirect_url = EXCLUDED.redirect_url,
				    url_lifetime_seconds = EXCLUDED.url_lifetime_seconds,
				    updated_at = EXCLUDED.updated_at
				""")
				.param("realmId", template.realmId())
				.param("templateKey", template.templateKey().name())
				.param("enabled", template.enabled())
				.param("fromAddress", template.fromAddress())
				.param("subject", template.subject())
				.param("bodyHtml", template.bodyHtml())
				.param("bodyText", template.bodyText())
				.param("redirectUrl", template.redirectUrl())
				.param("urlLifetimeSeconds", template.urlLifetimeSeconds())
				.param("updatedAt", Timestamp.from(template.updatedAt()))
				.update();
		return template;
	}

	public void insertDefaultsIfAbsent(UUID realmId, List<RealmEmailTemplate> defaults) {
		for (RealmEmailTemplate template : defaults) {
			this.jdbcClient.sql("""
					INSERT INTO realm_email_templates (
					    realm_id, template_key, enabled, from_address, subject,
					    body_html, body_text, redirect_url, url_lifetime_seconds, updated_at
					)
					VALUES (
					    :realmId, :templateKey, :enabled, :fromAddress, :subject,
					    :bodyHtml, :bodyText, :redirectUrl, :urlLifetimeSeconds, :updatedAt
					)
					ON CONFLICT (realm_id, template_key) DO NOTHING
					""")
					.param("realmId", realmId)
					.param("templateKey", template.templateKey().name())
					.param("enabled", template.enabled())
					.param("fromAddress", template.fromAddress())
					.param("subject", template.subject())
					.param("bodyHtml", template.bodyHtml())
					.param("bodyText", template.bodyText())
					.param("redirectUrl", template.redirectUrl())
					.param("urlLifetimeSeconds", template.urlLifetimeSeconds())
					.param("updatedAt", Timestamp.from(template.updatedAt()))
					.update();
		}
	}

	private static RealmEmailTemplate mapRow(ResultSet rs, int rowNum) throws SQLException {
		EmailTemplateKey key = EmailTemplateKey.parse(rs.getString("template_key"))
				.orElseThrow(() -> new IllegalStateException("Unknown email template key in database"));
		Integer urlLifetime = rs.getObject("url_lifetime_seconds", Integer.class);
		Timestamp updatedAt = rs.getTimestamp("updated_at");
		return new RealmEmailTemplate(
				rs.getObject("realm_id", UUID.class),
				key,
				rs.getBoolean("enabled"),
				rs.getString("from_address"),
				rs.getString("subject"),
				rs.getString("body_html"),
				rs.getString("body_text"),
				rs.getString("redirect_url"),
				urlLifetime,
				updatedAt != null ? updatedAt.toInstant() : Instant.EPOCH
		);
	}

}
