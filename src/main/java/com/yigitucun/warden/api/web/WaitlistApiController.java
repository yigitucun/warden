package com.yigitucun.warden.api.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.application.WaitlistPage;
import com.yigitucun.warden.accesscontrol.application.WaitlistService;
import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry;
import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus;
import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos.ApproveWaitlistRequest;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos.WaitlistEntryResponse;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos.WaitlistPageResponse;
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
@RequestMapping(path = "/api/v1/realms/{realm}/waitlist", produces = MediaType.APPLICATION_JSON_VALUE)
public class WaitlistApiController {

	private final RealmService realmService;
	private final WaitlistService waitlistService;
	private final AdminApiAuditHelper auditHelper;

	public WaitlistApiController(
			RealmService realmService,
			WaitlistService waitlistService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.waitlistService = waitlistService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public WaitlistPageResponse list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "status", required = false) String statusRaw,
			@RequestParam(name = "q", required = false) String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		WaitlistStatus statusFilter = (statusRaw != null && !statusRaw.isBlank()) ? WaitlistStatus.parse(statusRaw) : null;
		WaitlistPage result = this.waitlistService.findPageByRealm(realm.id(), statusFilter, query, page, size);
		return WaitlistPageResponse.from(result);
	}

	@GetMapping("/{entryId}")
	public WaitlistEntryResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("entryId") UUID entryId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		return WaitlistEntryResponse.from(this.waitlistService.getById(realm.id(), entryId));
	}

	@PostMapping("/{entryId}/approve")
	public WaitlistEntryResponse approve(
			@PathVariable("realm") String realmSlug,
			@PathVariable("entryId") UUID entryId,
			@RequestBody(required = false) ApproveWaitlistRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		List<UUID> roleIds = (body != null && body.roleIds() != null) ? body.roleIds() : List.of();
		String clientId = body != null ? body.clientId() : null;
		String actorName = resolveActorName(authentication);
		WaitlistService.ApproveResult result = this.waitlistService.approveAndInvite(
				realm,
				entryId,
				roleIds,
				clientId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.WAITLIST_APPROVED,
				"WAITLIST_ENTRY",
				result.entry().id().toString(),
				request,
				result.entry().email() + " invitation=" + result.invitation().invitation().id()
		);
		return WaitlistEntryResponse.from(result.entry());
	}

	@PostMapping("/{entryId}/reject")
	public WaitlistEntryResponse reject(
			@PathVariable("realm") String realmSlug,
			@PathVariable("entryId") UUID entryId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		String actorName = resolveActorName(authentication);
		WaitlistEntry updated = this.waitlistService.reject(
				realm,
				entryId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.WAITLIST_REJECTED,
				"WAITLIST_ENTRY",
				updated.id().toString(),
				request,
				updated.email()
		);
		return WaitlistEntryResponse.from(updated);
	}

	@DeleteMapping("/{entryId}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("entryId") UUID entryId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		String actorName = resolveActorName(authentication);
		WaitlistEntry existing = this.waitlistService.getById(realm.id(), entryId);
		this.waitlistService.delete(
				realm,
				entryId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.WAITLIST_DELETED,
				"WAITLIST_ENTRY",
				existing.id().toString(),
				request,
				existing.email()
		);
		return ResponseEntity.noContent().build();
	}

	private static String resolveActorName(Authentication authentication) {
		return AdminApiPrincipal.from(authentication)
				.map(AdminApiPrincipal::auditActor)
				.orElseGet(() -> authentication != null ? authentication.getName() : null);
	}

}
