package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.api.web.dto.OrganizationDomainApiDtos.CreateOrganizationDomainRequest;
import com.yigitucun.warden.api.web.dto.OrganizationDomainApiDtos.OrganizationDomainResponse;
import com.yigitucun.warden.api.web.dto.OrganizationDomainApiDtos.UpdateOrganizationDomainRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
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
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(
		path = "/api/v1/realms/{realm}/organizations/{orgId}/domains",
		produces = MediaType.APPLICATION_JSON_VALUE
)
public class OrganizationDomainApiController {

	private static final String TARGET_TYPE = "ORGANIZATION_DOMAIN";

	private final RealmService realmService;
	private final OrganizationLookup organizationLookup;
	private final OrganizationDomainService domainService;
	private final AdminApiAuditHelper auditHelper;

	public OrganizationDomainApiController(
			RealmService realmService,
			OrganizationLookup organizationLookup,
			OrganizationDomainService domainService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.organizationLookup = organizationLookup;
		this.domainService = domainService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<OrganizationDomainResponse> list(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		return this.domainService.findAllByOrganization(realm.id(), org.id()).stream()
				.map(OrganizationDomainResponse::from)
				.toList();
	}

	@GetMapping("/{domainId}")
	public OrganizationDomainResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("domainId") UUID domainId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationDomain domain = this.domainService.getById(realm.id(), org.id(), domainId);
		return OrganizationDomainResponse.from(domain);
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationDomainResponse> create(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody CreateOrganizationDomainRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		String actorName = resolveActorName(authentication);
		OrganizationDomain created = this.domainService.addDomain(
				realm.id(),
				org.id(),
				body.domain(),
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_DOMAIN_ADDED,
				TARGET_TYPE,
				created.id().toString(),
				request,
				"org=" + org.publicId() + " domain=" + created.domain()
		);
		URI location = URI.create(
				"/api/v1/realms/" + realm.name() + "/organizations/" + org.publicId() + "/domains/" + created.id());
		return ResponseEntity.created(location).body(OrganizationDomainResponse.from(created));
	}

	@PostMapping("/{domainId}/verify")
	public OrganizationDomainResponse verify(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("domainId") UUID domainId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		String actorName = resolveActorName(authentication);
		OrganizationDomain result = this.domainService.verifyDomain(
				realm.id(),
				org.id(),
				domainId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		if (result.isVerified()) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_DOMAIN_VERIFIED,
					TARGET_TYPE,
					result.id().toString(),
					request,
					"org=" + org.publicId() + " domain=" + result.domain()
			);
		}
		return OrganizationDomainResponse.from(result);
	}

	@PatchMapping(path = "/{domainId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationDomainResponse update(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("domainId") UUID domainId,
			@RequestBody UpdateOrganizationDomainRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null || body.discoveryEnabled() == null) {
			throw new IllegalArgumentException("discoveryEnabled must be provided");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		String actorName = resolveActorName(authentication);
		OrganizationDomain updated = this.domainService.setDiscoveryEnabled(
				realm.id(),
				org.id(),
				domainId,
				body.discoveryEnabled(),
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_DOMAIN_UPDATED,
				TARGET_TYPE,
				updated.id().toString(),
				request,
				"org=" + org.publicId() + " domain=" + updated.domain() + " discovery=" + updated.discoveryEnabled()
		);
		return OrganizationDomainResponse.from(updated);
	}

	@DeleteMapping("/{domainId}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("domainId") UUID domainId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationDomain existing = this.domainService.getById(realm.id(), org.id(), domainId);
		String actorName = resolveActorName(authentication);
		this.domainService.deleteDomain(
				realm.id(),
				org.id(),
				domainId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_DOMAIN_DELETED,
				TARGET_TYPE,
				existing.id().toString(),
				request,
				"org=" + org.publicId() + " domain=" + existing.domain()
		);
		return ResponseEntity.noContent().build();
	}

	private Organization resolveOrganization(UUID realmId, String orgIdentifier) {
		return this.organizationLookup.findByIdentifier(realmId, orgIdentifier)
				.or(() -> tryParseUuid(orgIdentifier).flatMap(id -> this.organizationLookup.findById(realmId, id)))
				.orElseThrow(() -> new OrganizationNotFoundException("Organization not found: " + orgIdentifier));
	}

	private static Optional<UUID> tryParseUuid(String raw) {
		if (raw == null || raw.isBlank()) {
			return Optional.empty();
		}
		try {
			return Optional.of(UUID.fromString(raw.trim()));
		}
		catch (IllegalArgumentException ex) {
			return Optional.empty();
		}
	}

	private static String resolveActorName(Authentication authentication) {
		return AdminApiPrincipal.from(authentication)
				.map(AdminApiPrincipal::auditActor)
				.orElseGet(() -> authentication != null ? authentication.getName() : null);
	}

}
