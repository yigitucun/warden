package com.yigitucun.warden.webhook.infrastructure;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.webhook.domain.RealmWebhook;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmWebhookRepository {

	private final JdbcClient jdbcClient;

	public RealmWebhookRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<RealmWebhook> findAllByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, name, target_url, secret_encrypted, enabled, event_types, created_at, updated_at
				FROM realm_webhooks
				WHERE realm_id = :realmId
				ORDER BY created_at DESC
				""")
				.param("realmId", realmId)
				.query(RealmWebhookRepository::mapRow)
				.list();
	}

	public List<RealmWebhook> findEnabledByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, name, target_url, secret_encrypted, enabled, event_types, created_at, updated_at
				FROM realm_webhooks
				WHERE realm_id = :realmId AND enabled = TRUE
				ORDER BY created_at ASC
				""")
				.param("realmId", realmId)
				.query(RealmWebhookRepository::mapRow)
				.list();
	}

	public Optional<RealmWebhook> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, name, target_url, secret_encrypted, enabled, event_types, created_at, updated_at
				FROM realm_webhooks
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(RealmWebhookRepository::mapRow)
				.optional();
	}

	/**
	 * Internal batch lookup used by cross-realm outbox delivery workers to avoid N+1 queries.
	 * Callers MUST verify {@code webhook.realmId().equals(delivery.realmId())} before using any result.
	 */
	public List<RealmWebhook> findByIds(Collection<UUID> ids) {
		if (ids == null || ids.isEmpty()) {
			return List.of();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, name, target_url, secret_encrypted, enabled, event_types, created_at, updated_at
				FROM realm_webhooks
				WHERE id IN (:ids)
				""")
				.param("ids", ids)
				.query(RealmWebhookRepository::mapRow)
				.list();
	}

	public RealmWebhook insert(RealmWebhook webhook) {
		String[] eventTypesArray = webhook.eventTypes().toArray(String[]::new);
		this.jdbcClient.sql("""
				INSERT INTO realm_webhooks (id, realm_id, name, target_url, secret_encrypted, enabled, event_types, created_at, updated_at)
				VALUES (:id, :realmId, :name, :targetUrl, :secretEncrypted, :enabled, :eventTypes, :createdAt, :updatedAt)
				""")
				.param("id", webhook.id())
				.param("realmId", webhook.realmId())
				.param("name", webhook.name())
				.param("targetUrl", webhook.targetUrl())
				.param("secretEncrypted", webhook.secretEncrypted())
				.param("enabled", webhook.enabled())
				.param("eventTypes", eventTypesArray)
				.param("createdAt", Timestamp.from(webhook.createdAt()))
				.param("updatedAt", Timestamp.from(webhook.updatedAt()))
				.update();
		return webhook;
	}

	public int update(RealmWebhook webhook) {
		String[] eventTypesArray = webhook.eventTypes().toArray(String[]::new);
		return this.jdbcClient.sql("""
				UPDATE realm_webhooks
				SET name = :name,
				    target_url = :targetUrl,
				    enabled = :enabled,
				    event_types = :eventTypes,
				    updated_at = :updatedAt
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", webhook.realmId())
				.param("id", webhook.id())
				.param("name", webhook.name())
				.param("targetUrl", webhook.targetUrl())
				.param("enabled", webhook.enabled())
				.param("eventTypes", eventTypesArray)
				.param("updatedAt", Timestamp.from(webhook.updatedAt()))
				.update();
	}

	public int updateSecret(UUID realmId, UUID id, String secretEncrypted, Instant updatedAt) {
		return this.jdbcClient.sql("""
				UPDATE realm_webhooks
				SET secret_encrypted = :secretEncrypted,
				    updated_at = :updatedAt
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("secretEncrypted", secretEncrypted)
				.param("updatedAt", Timestamp.from(updatedAt))
				.update();
	}

	public int deleteByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				DELETE FROM realm_webhooks
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.update();
	}

	private static RealmWebhook mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp createdAt = rs.getTimestamp("created_at");
		Timestamp updatedAt = rs.getTimestamp("updated_at");
		return new RealmWebhook(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("target_url"),
				rs.getString("secret_encrypted"),
				rs.getBoolean("enabled"),
				readStringArray(rs.getArray("event_types")),
				createdAt != null ? createdAt.toInstant() : Instant.EPOCH,
				updatedAt != null ? updatedAt.toInstant() : Instant.EPOCH
		);
	}

	private static List<String> readStringArray(Array sqlArray) throws SQLException {
		if (sqlArray == null) {
			return List.of();
		}
		Object raw = sqlArray.getArray();
		if (!(raw instanceof Object[] items)) {
			return List.of();
		}
		List<String> result = new ArrayList<>(items.length);
		for (Object item : items) {
			if (item != null) {
				result.add(item.toString());
			}
		}
		return List.copyOf(result);
	}

}
