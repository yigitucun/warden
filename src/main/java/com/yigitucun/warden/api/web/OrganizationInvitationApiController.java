package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.api.web.dto.OrganizationInvitationApiDtos.CreateOrganizationInvitationRequest;
import com.yigitucun.warden.api.web.dto.OrganizationInvitationApiDtos.OrganizationInvitationPageResponse;
import com.yigitucun.warden.api.web.dto.OrganizationInvitationApiDtos.OrganizationInvitationResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.invitation.application.InvitationPage;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.domain.Organization;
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
@RequestMapping(
		path = "/api/v1/realms/{realm}/organizations/{orgId}/invitations",
		produces = MediaType.APPLICATION_JSON_VALUE
)
public class OrganizationInvitationApiController {

	private static final String TARGET_TYPE = "USER_INVITATION";

	private final RealmService realmService;
	private final OrganizationLookup organizationLookup;
	private final UserInvitationService invitationService;
	private final AdminApiAuditHelper auditHelper;

	public OrganizationInvitationApiController(
			RealmService realmService,
			OrganizationLookup organizationLookup,
			UserInvitationService invitationService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.organizationLookup = organizationLookup;
		this.invitationService = invitationService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public OrganizationInvitationPageResponse list(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		InvitationPage result = this.invitationService.findPageByOrganization(realm.id(), org.id(), page, size);
		return OrganizationInvitationPageResponse.from(result);
	}

	@GetMapping("/{invitationId}")
	public OrganizationInvitationResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("invitationId") UUID invitationId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		UserInvitationView invitation = this.invitationService.getByOrganizationAndId(realm.id(), org.id(), invitationId);
		return OrganizationInvitationResponse.from(invitation);
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationInvitationResponse> create(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody CreateOrganizationInvitationRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		String actorName = resolveActorName(authentication);
		IssuedUserInvitation issued = this.invitationService.createOrgInvitation(
				realm,
				org.id(),
				body.email(),
				body.orgRoleIds(),
				body.clientId(),
				body.connectionKey(),
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_INVITED,
				TARGET_TYPE,
				issued.invitation().id().toString(),
				request,
				"org=" + org.publicId() + " email=" + issued.invitation().email()
		);
		URI location = URI.create(
				"/api/v1/realms/" + realm.name() + "/organizations/" + org.publicId()
						+ "/invitations/" + issued.invitation().id());
		return ResponseEntity.created(location).body(OrganizationInvitationResponse.from(issued.invitation()));
	}

	@PostMapping("/{invitationId}/resend")
	public OrganizationInvitationResponse resend(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("invitationId") UUID invitationId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		String actorName = resolveActorName(authentication);
		IssuedUserInvitation resent = this.invitationService.resendOrgInvitation(
				realm,
				org.id(),
				invitationId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_INVITATION_RESENT,
				TARGET_TYPE,
				resent.invitation().id().toString(),
				request,
				"org=" + org.publicId() + " email=" + resent.invitation().email()
		);
		return OrganizationInvitationResponse.from(resent.invitation());
	}

	@DeleteMapping("/{invitationId}")
	public ResponseEntity<Void> revoke(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("invitationId") UUID invitationId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		String actorName = resolveActorName(authentication);
		UserInvitationView revoked = this.invitationService.revokeOrgInvitation(
				realm,
				org.id(),
				invitationId,
				null,
				actorName,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				false
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_INVITATION_REVOKED,
				TARGET_TYPE,
				revoked.id().toString(),
				request,
				"org=" + org.publicId() + " email=" + revoked.email()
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
