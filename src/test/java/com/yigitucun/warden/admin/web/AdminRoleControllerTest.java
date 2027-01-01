package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.audit.infrastructure.AuditLogQueryRepository;
import com.yigitucun.warden.audit.infrastructure.AuditLogRepository;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.application.WardenAuditActorResolver;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.web.WardenLocalizer;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AdminRoleControllerTest {

	@Test
	void updateDescriptionRecordsClientIpAndUserAgentInAuditLog() {
		RealmService realmService = mock(RealmService.class);
		RoleService roleService = mock(RoleService.class);
		PermissionService permissionService = mock(PermissionService.class);
		AuditLogRepository auditLogRepository = mock(AuditLogRepository.class);
		AuditLogQueryRepository auditLogQueryRepository = mock(AuditLogQueryRepository.class);
		when(auditLogRepository.save(any(AuditLog.class))).thenAnswer(inv -> inv.getArgument(0));
		AuditLogService auditLogService = new AuditLogService(
				auditLogRepository,
				auditLogQueryRepository,
				(ApplicationEventPublisher) null,
				new WardenAuditActorResolver()
		);
		AdminLayoutSupport layoutSupport = mock(AdminLayoutSupport.class);
		WardenLocalizer localizer = mock(WardenLocalizer.class);
		when(localizer.text("admin.roles.status.updated", "editor")).thenReturn("Role updated");

		AdminRoleController controller = new AdminRoleController(
				realmService,
				roleService,
				permissionService,
				auditLogService,
				layoutSupport,
				localizer
		);

		UUID realmId = UUID.randomUUID();
		UUID roleId = UUID.randomUUID();
		UUID actorId = UUID.randomUUID();
		Instant now = Instant.now();
		Realm realm = new Realm(
				realmId, "acme", "Acme", true,
				8, false, false, false, false,
				true, 5, 900,
				false, false, false, false,
				now, now
		);
		Role existing = new Role(roleId, realmId, "editor", "Old description", now);
		Role updated = new Role(roleId, realmId, "editor", "New description", now);

		when(realmService.findByName("acme")).thenReturn(Optional.of(realm));
		when(roleService.findById(realmId, roleId)).thenReturn(Optional.of(existing));
		when(roleService.updateDescription(realmId, roleId, "New description")).thenReturn(updated);

		WardenUserDetails principal = new WardenUserDetails(realmId, actorId, "admin", "hash", true, List.of("ADMIN"));
		Authentication auth = new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());

		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/admin/realms/acme/roles/" + roleId);
		request.setRemoteAddr("203.0.113.42");
		request.addHeader("User-Agent", "Warden-AuditTest/1.7.1");
		RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

		String view = controller.updateDescription("acme", roleId, "New description", auth, request, redirectAttributes);

		assertThat(view).isEqualTo("redirect:/admin/realms/acme/roles/" + roleId);
		ArgumentCaptor<AuditLog> captor = ArgumentCaptor.forClass(AuditLog.class);
		verify(auditLogRepository).save(captor.capture());
		AuditLog recorded = captor.getValue();
		assertThat(recorded.realmId()).isEqualTo(realmId);
		assertThat(recorded.actorUserId()).isEqualTo(actorId);
		assertThat(recorded.actorUsername()).isEqualTo("admin");
		assertThat(recorded.action()).isEqualTo(AuditAction.ROLE_UPDATED.name());
		assertThat(recorded.targetType()).isEqualTo("ROLE");
		assertThat(recorded.targetId()).isEqualTo(roleId.toString());
		assertThat(recorded.ipAddress()).isEqualTo("203.0.113.42");
		assertThat(recorded.userAgent()).isEqualTo("Warden-AuditTest/1.7.1");
		assertThat(recorded.details()).isEqualTo("editor");
	}

}
