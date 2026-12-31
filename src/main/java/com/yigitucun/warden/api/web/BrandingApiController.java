package com.yigitucun.warden.api.web;

import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.BrandingMetadataResponse;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.BrandingResponse;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.PutBrandingRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/branding", produces = MediaType.APPLICATION_JSON_VALUE)
public class BrandingApiController {

	private final RealmService realmService;
	private final RealmBrandingService brandingService;
	private final AdminApiAuditHelper auditHelper;

	public BrandingApiController(
			RealmService realmService,
			RealmBrandingService brandingService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.brandingService = brandingService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public BrandingResponse get(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return BrandingResponse.from(this.brandingService.getOrDefaults(realm.id()));
	}

	@GetMapping("/metadata")
	public BrandingMetadataResponse metadata(@PathVariable("realm") String realmSlug) {
		this.realmService.getByName(realmSlug);
		return BrandingMetadataResponse.create();
	}

	@PutMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public BrandingResponse put(
			@PathVariable("realm") String realmSlug,
			@RequestBody PutBrandingRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		RealmBranding saved = this.brandingService.save(realm.id(), body.toUpdate());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.REALM_BRANDING_UPDATED,
				"REALM_BRANDING",
				realm.id().toString(),
				request,
				realm.name()
		);
		return BrandingResponse.from(saved);
	}

	@DeleteMapping
	public ResponseEntity<Void> reset(
			@PathVariable("realm") String realmSlug,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		this.brandingService.reset(realm.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.REALM_BRANDING_RESET,
				"REALM_BRANDING",
				realm.id().toString(),
				request,
				realm.name()
		);
		return ResponseEntity.noContent().build();
	}

}
