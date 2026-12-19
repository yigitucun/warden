package com.yigitucun.warden.audit.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("audit_logs")
public record AuditLog(
		@Id UUID id,
		UUID realmId,
		UUID actorUserId,
		String actorUsername,
		String action,
		String targetType,
		String targetId,
		String ipAddress,
		String userAgent,
		String details,
		Instant createdAt
) {

	public static AuditLog create(
			UUID realmId,
			UUID actorUserId,
			String actorUsername,
			String action,
			String targetType,
			String targetId,
			String ipAddress,
			String userAgent,
			String details,
			Instant createdAt
	) {
		return new AuditLog(
				null,
				realmId,
				actorUserId,
				actorUsername,
				action,
				targetType,
				targetId,
				ipAddress,
				userAgent,
				details,
				createdAt
		);
	}

}
