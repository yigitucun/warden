package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.DelegatedAdminApiDtos.DelegatedAdminResponse;
import com.yigitucun.warden.api.web.dto.DelegatedAdminApiDtos.GrantDelegatedAdminRequest;
import com.yigitucun.warden.api.web.dto.DelegatedAdminApiDtos.UpdateDelegatedAdminRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminValidationException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminView;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/delegated-admins", produces = MediaType.APPLICATION_JSON_VALUE)
public class DelegatedAdminApiController {

	private final RealmService realmService;
	private final DelegatedRealmAdminService delegatedRealmAdminService;
	private final AdminApiAuditHelper auditHelper;

	public DelegatedAdminApiController(
			RealmService realmService,
			DelegatedRealmAdminService delegatedRealmAdminService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.delegatedRealmAdminService = delegatedRealmAdminService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<DelegatedAdminResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = getNonMasterRealm(realmSlug);
		return this.delegatedRealmAdminService.listByTargetRealm(realm.id()).stream()
				.map(DelegatedAdminResponse::from)
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<DelegatedAdminResponse> grant(
			@PathVariable("realm") String realmSlug,
			@RequestBody GrantDelegatedAdminRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new DelegatedAdminValidationException("Request body must not be null");
		}
		Realm realm = getNonMasterRealm(realmSlug);
		DelegatedAdminAccessLevel accessLevel = parseAccessLevel(body.accessLevel());
		DelegatedRealmAdminView created = this.delegatedRealmAdminService.grant(
				realm.id(), body.userId(), accessLevel, null);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.DELEGATED_ADMIN_GRANTED,
				"DELEGATED_ADMIN",
				created.userId().toString(),
				request,
				created.username() + ":" + created.accessLevel().name()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/delegated-admins/" + created.userId());
		return ResponseEntity.created(location).body(DelegatedAdminResponse.from(created));
	}

	@PutMapping(path = "/{userId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public DelegatedAdminResponse put(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@RequestBody UpdateDelegatedAdminRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		return performUpdate(realmSlug, userId, body, authentication, request);
	}

	@PatchMapping(path = "/{userId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public DelegatedAdminResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@RequestBody UpdateDelegatedAdminRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		return performUpdate(realmSlug, userId, body, authentication, request);
	}

	@DeleteMapping("/{userId}")
	public ResponseEntity<Void> revoke(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = getNonMasterRealm(realmSlug);
		DelegatedRealmAdminView removed = this.delegatedRealmAdminService.revoke(realm.id(), userId);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.DELEGATED_ADMIN_REVOKED,
				"DELEGATED_ADMIN",
				removed.userId().toString(),
				request,
				removed.username() + ":" + removed.accessLevel().name()
		);
		return ResponseEntity.noContent().build();
	}

	private DelegatedAdminResponse performUpdate(
			String realmSlug,
			UUID userId,
			UpdateDelegatedAdminRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new DelegatedAdminValidationException("Request body must not be null");
		}
		Realm realm = getNonMasterRealm(realmSlug);
		DelegatedAdminAccessLevel accessLevel = parseAccessLevel(body.accessLevel());
		DelegatedRealmAdminView updated = this.delegatedRealmAdminService.updateAccessLevel(
				realm.id(), userId, accessLevel);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.DELEGATED_ADMIN_UPDATED,
				"DELEGATED_ADMIN",
				updated.userId().toString(),
				request,
				updated.username() + ":" + updated.accessLevel().name()
		);
		return DelegatedAdminResponse.from(updated);
	}

	private Realm getNonMasterRealm(String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		if (realm.isMaster()) {
			throw new DelegatedAdminValidationException(
					"Delegated admin assignments cannot target the master realm");
		}
		return realm;
	}

	private static DelegatedAdminAccessLevel parseAccessLevel(String raw) {
		try {
			return DelegatedAdminAccessLevel.parse(raw);
		}
		catch (IllegalArgumentException ex) {
			throw new DelegatedAdminValidationException(ex.getMessage());
		}
	}

}
