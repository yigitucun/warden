package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequestMapping("/admin/realms/{realm}/audit-logs")
public class AdminAuditLogController {

	private final RealmService realmService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;

	public AdminAuditLogController(
			RealmService realmService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport
	) {
		this.realmService = realmService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "action", defaultValue = "") String actionFilter,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
		AdminLayoutModel layout = this.layoutSupport.createLayout("audit-logs", realm.name(), authentication, csrfToken);
		String trimmedAction = actionFilter.trim();
		AuditLogPage logPage = this.auditLogService.findPageByRealm(realm.id(), trimmedAction, page, size);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("logPage", logPage);
		model.addAttribute("selectedAction", trimmedAction);
		model.addAttribute("availableActions", List.of(AuditAction.values()));
		return "pages/admin/audit/list";
	}

	public static String badgeVariant(String action) {
		if (action == null) {
			return "outline";
		}
		if (action.endsWith("_DELETED")
				|| action.equals(AuditAction.LOGIN_FAILURE.name())
				|| action.equals(AuditAction.JWK_REVOKED.name())
				|| action.equals(AuditAction.DELEGATED_ADMIN_REVOKED.name())
				|| action.equals(AuditAction.REFRESH_TOKEN_REUSE_DETECTED.name())
				|| action.equals(AuditAction.RATE_LIMIT_EXCEEDED.name())
				|| action.equals(AuditAction.DEVICE_AUTHORIZATION_DENIED.name())) {
			return "destructive";
		}
		if (action.equals(AuditAction.DELEGATED_ADMIN_UPDATED.name())
				|| action.equals(AuditAction.FEDERATED_IDENTITY_UNLINKED.name())
				|| action.equals(AuditAction.USERS_BULK_IMPORTED.name())
				|| action.contains("ROTATED")
				|| action.contains("RESET")
				|| action.contains("REVOKED")
				|| action.endsWith("_REMOVED")
				|| action.endsWith("_DISABLED")) {
			return "secondary";
		}
		return "outline";
	}

}
