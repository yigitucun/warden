package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos.AccessRuleResponse;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos.CreateAccessRuleRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/access-rules", produces = MediaType.APPLICATION_JSON_VALUE)
public class AccessRuleApiController {

	private final RealmService realmService;
	private final AccessRuleService accessRuleService;
	private final AdminApiAuditHelper auditHelper;

	public AccessRuleApiController(
			RealmService realmService,
			AccessRuleService accessRuleService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.accessRuleService = accessRuleService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<AccessRuleResponse> list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "ruleType", required = false) String ruleTypeRaw,
			@RequestParam(name = "matchType", required = false) String matchTypeRaw
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		AccessRuleType ruleType = (ruleTypeRaw != null && !ruleTypeRaw.isBlank()) ? AccessRuleType.parse(ruleTypeRaw) : null;
		AccessRuleMatchType matchType = (matchTypeRaw != null && !matchTypeRaw.isBlank()) ? AccessRuleMatchType.parse(matchTypeRaw) : null;
		return this.accessRuleService.listByRealm(realm.id(), ruleType, matchType).stream()
				.map(AccessRuleResponse::from)
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<AccessRuleResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateAccessRuleRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		String actorName = resolveActorName(authentication);
		RealmAccessRule created = this.accessRuleService.create(
				realm.id(),
				body.ruleType(),
				body.matchType(),
				body.value(),
				body.reason(),
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ACCESS_RULE_CREATED,
				"ACCESS_RULE",
				created.id().toString(),
				request,
				created.ruleType().name() + ":" + created.matchType().name() + "=" + created.value()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/access-rules/" + created.id());
		return ResponseEntity.created(location).body(AccessRuleResponse.from(created));
	}

	@DeleteMapping("/{ruleId}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("ruleId") UUID ruleId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		RealmAccessRule existing = this.accessRuleService.getById(realm.id(), ruleId);
		String actorName = resolveActorName(authentication);
		this.accessRuleService.delete(
				realm.id(),
				ruleId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ACCESS_RULE_DELETED,
				"ACCESS_RULE",
				existing.id().toString(),
				request,
				existing.ruleType().name() + ":" + existing.matchType().name() + "=" + existing.value()
		);
		return ResponseEntity.noContent().build();
	}

	private static String resolveActorName(Authentication authentication) {
		return AdminApiPrincipal.from(authentication)
				.map(AdminApiPrincipal::auditActor)
				.orElseGet(() -> authentication != null ? authentication.getName() : null);
	}

}
