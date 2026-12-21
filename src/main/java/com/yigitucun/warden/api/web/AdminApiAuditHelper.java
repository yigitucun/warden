package com.yigitucun.warden.api.web;

import java.util.UUID;

import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * Shared audit logging helper for all Admin REST API controllers.
 *
 * <p>Records service-account mutations in {@code audit_logs} with:
 * <ul>
 *   <li>{@code actor_user_id = null} (no human user session)</li>
 *   <li>{@code actor_username = "client:<issuerRealmSlug>:<clientId>"}</li>
 * </ul>
 */
@Component
public class AdminApiAuditHelper {

	private final AuditLogService auditLogService;

	public AdminApiAuditHelper(AuditLogService auditLogService) {
		this.auditLogService = auditLogService;
	}

	public void record(
			UUID realmId,
			Authentication authentication,
			AuditAction action,
			String targetType,
			String targetId,
			HttpServletRequest request,
			String details
	) {
		String actorUsername = AdminApiPrincipal.from(authentication)
				.map(AdminApiPrincipal::auditActor)
				.orElseGet(() -> authentication != null ? authentication.getName() : null);
		String ipAddress = request != null ? request.getRemoteAddr() : null;
		String userAgent = request != null ? request.getHeader("User-Agent") : null;
		this.auditLogService.record(
				realmId,
				null,
				actorUsername,
				action,
				targetType,
				targetId,
				ipAddress,
				userAgent,
				details
		);
	}

}
