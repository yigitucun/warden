package com.yigitucun.warden.api.web;

import java.time.Instant;

import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.AuditLogPageResponse;
import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/audit-logs", produces = MediaType.APPLICATION_JSON_VALUE)
public class AuditLogApiController {

	private final RealmService realmService;
	private final AuditLogService auditLogService;

	public AuditLogApiController(RealmService realmService, AuditLogService auditLogService) {
		this.realmService = realmService;
		this.auditLogService = auditLogService;
	}

	@GetMapping
	public AuditLogPageResponse list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "action", required = false) String action,
			@RequestParam(name = "actor", required = false) String actor,
			@RequestParam(name = "from", required = false) Instant from,
			@RequestParam(name = "to", required = false) Instant to,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		AuditLogPage logPage = this.auditLogService.findPageByRealm(
				realm.id(),
				action,
				actor,
				from,
				to,
				page,
				size
		);
		return AuditLogPageResponse.from(logPage);
	}

}
