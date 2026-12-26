package com.yigitucun.warden.invitation.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.invitation.domain.UserInvitation;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserInvitationRepository {

	private final JdbcClient jdbcClient;

	public UserInvitationRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public UserInvitation insert(UserInvitation invitation, Collection<UUID> roleIds) {
		UUID id = invitation.id() != null ? invitation.id() : UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO user_invitations (
				    id, realm_id, email, token_hash, client_id, inviter_user_id, inviter_name,
				    expires_at, accepted_at, revoked_at, last_sent_at, created_at, updated_at
				)
				VALUES (
				    :id, :realmId, :email, :tokenHash, :clientId, :inviterUserId, :inviterName,
				    :expiresAt, :acceptedAt, :revokedAt, :lastSentAt, :createdAt, :updatedAt
				)
				""")
				.param("id", id)
				.param("realmId", invitation.realmId())
				.param("email", invitation.email())
				.param("tokenHash", invitation.tokenHash())
				.param("clientId", invitation.clientId())
				.param("inviterUserId", invitation.inviterUserId())
				.param("inviterName", invitation.inviterName())
				.param("expiresAt", Timestamp.from(invitation.expiresAt()))
				.param("acceptedAt", toTimestamp(invitation.acceptedAt()))
				.param("revokedAt", toTimestamp(invitation.revokedAt()))
				.param("lastSentAt", Timestamp.from(invitation.lastSentAt()))
				.param("createdAt", Timestamp.from(invitation.createdAt()))
				.param("updatedAt", Timestamp.from(invitation.updatedAt()))
				.update();

		if (roleIds != null && !roleIds.isEmpty()) {
			for (UUID roleId : roleIds) {
				this.jdbcClient.sql("""
						INSERT INTO user_invitation_roles (invitation_id, role_id, realm_id)
						VALUES (:invitationId, :roleId, :realmId)
						ON CONFLICT (invitation_id, role_id) DO NOTHING
						""")
						.param("invitationId", id)
						.param("roleId", roleId)
						.param("realmId", invitation.realmId())
						.update();
			}
		}

		return new UserInvitation(
				id,
				invitation.realmId(),
				invitation.email(),
				invitation.tokenHash(),
				invitation.clientId(),
				invitation.inviterUserId(),
				invitation.inviterName(),
				invitation.expiresAt(),
				invitation.acceptedAt(),
				invitation.revokedAt(),
				invitation.lastSentAt(),
				invitation.createdAt(),
				invitation.updatedAt()
		);
	}

	public Optional<UserInvitation> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, email, token_hash, client_id, inviter_user_id, inviter_name,
				       expires_at, accepted_at, revoked_at, last_sent_at, created_at, updated_at
				FROM user_invitations
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(this::mapRow)
				.optional();
	}

	public Optional<UserInvitation> findByRealmIdAndTokenHash(UUID realmId, String tokenHash) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, email, token_hash, client_id, inviter_user_id, inviter_name,
				       expires_at, accepted_at, revoked_at, last_sent_at, created_at, updated_at
				FROM user_invitations
				WHERE realm_id = :realmId AND token_hash = :tokenHash
				""")
				.param("realmId", realmId)
				.param("tokenHash", tokenHash)
				.query(this::mapRow)
				.optional();
	}

	public boolean existsActivePendingByRealmIdAndEmail(UUID realmId, String email, Instant now) {
		Integer count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM user_invitations
				WHERE realm_id = :realmId
				  AND email = :email
				  AND accepted_at IS NULL
				  AND revoked_at IS NULL
				  AND expires_at > :now
				""")
				.param("realmId", realmId)
				.param("email", email)
				.param("now", Timestamp.from(now))
				.query(Integer.class)
				.single();
		return count != null && count > 0;
	}

	public long countByRealm(UUID realmId) {
		Long count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM user_invitations
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
		return count != null ? count : 0L;
	}

	public List<UserInvitation> findPageByRealm(UUID realmId, int limit, int offset) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, email, token_hash, client_id, inviter_user_id, inviter_name,
				       expires_at, accepted_at, revoked_at, last_sent_at, created_at, updated_at
				FROM user_invitations
				WHERE realm_id = :realmId
				ORDER BY created_at DESC, id DESC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRow)
				.list();
	}

	public Map<UUID, List<InvitationRoleRef>> findRolesByInvitationIds(UUID realmId, Collection<UUID> invitationIds) {
		if (invitationIds == null || invitationIds.isEmpty()) {
			return Map.of();
		}
		Map<UUID, List<InvitationRoleRef>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT uir.invitation_id, r.id AS role_id, r.name AS role_name
				FROM user_invitation_roles uir
				JOIN roles r ON r.realm_id = uir.realm_id AND r.id = uir.role_id
				WHERE uir.realm_id = :realmId
				  AND uir.invitation_id IN (:invitationIds)
				ORDER BY r.name ASC
				""")
				.param("realmId", realmId)
				.param("invitationIds", invitationIds)
				.query((rs, rowNum) -> new InvitationRoleRow(
						rs.getObject("invitation_id", UUID.class),
						rs.getObject("role_id", UUID.class),
						rs.getString("role_name")
				))
				.list()
				.forEach(row -> result
						.computeIfAbsent(row.invitationId(), ignored -> new ArrayList<>())
						.add(new InvitationRoleRef(row.roleId(), row.roleName())));
		return result;
	}

	public boolean updateForResend(UUID realmId, UUID id, String newTokenHash, Instant newExpiresAt, Instant sentAt) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_invitations
				SET token_hash = :tokenHash,
				    expires_at = :expiresAt,
				    last_sent_at = :sentAt,
				    updated_at = :sentAt
				WHERE realm_id = :realmId
				  AND id = :id
				  AND accepted_at IS NULL
				  AND revoked_at IS NULL
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("tokenHash", newTokenHash)
				.param("expiresAt", Timestamp.from(newExpiresAt))
				.param("sentAt", Timestamp.from(sentAt))
				.update();
		return updated == 1;
	}

	public boolean markRevoked(UUID realmId, UUID id, Instant now) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_invitations
				SET revoked_at = :now,
				    updated_at = :now
				WHERE realm_id = :realmId
				  AND id = :id
				  AND accepted_at IS NULL
				  AND revoked_at IS NULL
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("now", Timestamp.from(now))
				.update();
		return updated == 1;
	}

	public int consumeAtomically(UUID realmId, String tokenHash, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE user_invitations
				SET accepted_at = :now,
				    updated_at = :now
				WHERE token_hash = :tokenHash
				  AND realm_id = :realmId
				  AND accepted_at IS NULL
				  AND revoked_at IS NULL
				  AND expires_at > :now
				""")
				.param("tokenHash", tokenHash)
				.param("realmId", realmId)
				.param("now", Timestamp.from(now))
				.update();
	}

	private UserInvitation mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp acceptedAt = rs.getTimestamp("accepted_at");
		Timestamp revokedAt = rs.getTimestamp("revoked_at");
		return new UserInvitation(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("email"),
				rs.getString("token_hash"),
				rs.getString("client_id"),
				rs.getObject("inviter_user_id", UUID.class),
				rs.getString("inviter_name"),
				rs.getTimestamp("expires_at").toInstant(),
				acceptedAt != null ? acceptedAt.toInstant() : null,
				revokedAt != null ? revokedAt.toInstant() : null,
				rs.getTimestamp("last_sent_at").toInstant(),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private static Timestamp toTimestamp(Instant instant) {
		return instant != null ? Timestamp.from(instant) : null;
	}

	public record InvitationRoleRef(UUID roleId, String roleName) {
	}

	private record InvitationRoleRow(UUID invitationId, UUID roleId, String roleName) {
	}

}
