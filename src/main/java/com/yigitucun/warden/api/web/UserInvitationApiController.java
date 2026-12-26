package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.UUID;

import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.api.web.dto.UserInvitationApiDtos.CreateInvitationRequest;
import com.yigitucun.warden.api.web.dto.UserInvitationApiDtos.InvitationPageResponse;
import com.yigitucun.warden.api.web.dto.UserInvitationApiDtos.InvitationResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.invitation.application.InvitationPage;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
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
@RequestMapping(path = "/api/v1/realms/{realm}/invitations", produces = MediaType.APPLICATION_JSON_VALUE)
public class UserInvitationApiController {

	private final RealmService realmService;
	private final UserInvitationService invitationService;
	private final AdminApiAuditHelper auditHelper;

	public UserInvitationApiController(
			RealmService realmService,
			UserInvitationService invitationService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.invitationService = invitationService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public InvitationPageResponse list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		InvitationPage result = this.invitationService.findPageByRealm(realm.id(), page, size);
		return InvitationPageResponse.from(result);
	}

	@GetMapping("/{invitationId}")
	public InvitationResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("invitationId") UUID invitationId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		UserInvitationView invitation = this.invitationService.getById(realm.id(), invitationId);
		return InvitationResponse.from(invitation);
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<InvitationResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateInvitationRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		String actorName = resolveActorName(authentication);
		IssuedUserInvitation issued = this.invitationService.createInvitation(
				realm,
				body.email(),
				body.roleIds(),
				body.clientId(),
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
				"USER_INVITATION",
				issued.invitation().id().toString(),
				request,
				issued.invitation().email()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/invitations/" + issued.invitation().id());
		return ResponseEntity.created(location).body(InvitationResponse.from(issued.invitation()));
	}

	@PostMapping("/{invitationId}/resend")
	public InvitationResponse resend(
			@PathVariable("realm") String realmSlug,
			@PathVariable("invitationId") UUID invitationId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		String actorName = resolveActorName(authentication);
		IssuedUserInvitation resent = this.invitationService.resendInvitation(
				realm,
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
				"USER_INVITATION",
				resent.invitation().id().toString(),
				request,
				resent.invitation().email()
		);
		return InvitationResponse.from(resent.invitation());
	}

	@DeleteMapping("/{invitationId}")
	public ResponseEntity<Void> revoke(
			@PathVariable("realm") String realmSlug,
			@PathVariable("invitationId") UUID invitationId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		String actorName = resolveActorName(authentication);
		UserInvitationView revoked = this.invitationService.revokeInvitation(
				realm,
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
				"USER_INVITATION",
				revoked.id().toString(),
				request,
				revoked.email()
		);
		return ResponseEntity.noContent().build();
	}

	private static String resolveActorName(Authentication authentication) {
		return AdminApiPrincipal.from(authentication)
				.map(AdminApiPrincipal::auditActor)
				.orElseGet(() -> authentication != null ? authentication.getName() : null);
	}

}
