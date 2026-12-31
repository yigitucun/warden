package com.yigitucun.warden.scim.application;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.scim.application.ScimUserModels.ParsedName;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserGroupView;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserInput;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserPage;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserView;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimFilter;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import com.yigitucun.warden.scim.domain.ScimUserPatchAction;
import com.yigitucun.warden.scim.infrastructure.ScimUserQueryRepository;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * SCIM 2.0 {@code /Users} lifecycle application service with strict realm/organization isolation
 * and immediate deprovisioning (session revocation, OAuth2 token revocation, Back-Channel Logout,
 * trusted-device revocation, and audit/webhook emission).
 */
@Service
@Transactional(readOnly = true)
public class ScimUserService {

	private final UserService userService;
	private final ScimUserQueryRepository queryRepository;
	private final OrganizationService organizationService;
	private final UserSessionService userSessionService;
	private final TrustedDeviceService trustedDeviceService;
	private final CredentialService credentialService;
	private final AuditLogService auditLogService;

	public ScimUserService(
			UserService userService,
			ScimUserQueryRepository queryRepository,
			OrganizationService organizationService,
			UserSessionService userSessionService,
			TrustedDeviceService trustedDeviceService,
			CredentialService credentialService,
			AuditLogService auditLogService
	) {
		this.userService = userService;
		this.queryRepository = queryRepository;
		this.organizationService = organizationService;
		this.userSessionService = userSessionService;
		this.trustedDeviceService = trustedDeviceService;
		this.credentialService = credentialService;
		this.auditLogService = auditLogService;
	}

	public ScimUserPage listUsers(
			ScimPrincipal principal,
			@Nullable String rawFilter,
			@Nullable Integer startIndexParam,
			@Nullable Integer countParam
	) {
		return listUsers(principal, rawFilter, startIndexParam, countParam, false);
	}

	public ScimUserPage listUsers(
			ScimPrincipal principal,
			@Nullable String rawFilter,
			@Nullable Integer startIndexParam,
			@Nullable Integer countParam,
			boolean excludeGroups
	) {
		ScimFilter filter = ScimFilterParser.parse(rawFilter);
		int startIndex = (startIndexParam == null || startIndexParam < 1)
				? ScimConstants.DEFAULT_START_INDEX
				: startIndexParam;
		int count = (countParam == null)
				? ScimConstants.DEFAULT_COUNT
				: Math.clamp(countParam, 0, ScimConstants.MAX_COUNT);

		long totalResults = this.queryRepository.countUsers(
				principal.realmId(),
				principal.organizationId(),
				filter
		);
		long offsetLong = (long) startIndex - 1L;
		if (count == 0 || totalResults == 0 || offsetLong >= totalResults || offsetLong > Integer.MAX_VALUE) {
			return new ScimUserPage(List.of(), excludeGroups ? null : Map.of(), totalResults, startIndex);
		}
		List<User> users = this.queryRepository.findUsers(
				principal.realmId(),
				principal.organizationId(),
				filter,
				count,
				(int) offsetLong
		);
		Map<UUID, List<ScimUserGroupView>> groupsByUserId = null;
		if (!excludeGroups && !users.isEmpty()) {
			List<UUID> userIds = users.stream().map(User::id).toList();
			groupsByUserId = this.queryRepository.findGroupsForUsers(
					principal.realmId(),
					principal.organizationId(),
					userIds
			);
		}
		return new ScimUserPage(users, groupsByUserId, totalResults, startIndex);
	}

	public ScimUserView getUserView(ScimPrincipal principal, String rawUserId, boolean excludeGroups) {
		User user = getUser(principal, rawUserId);
		if (excludeGroups) {
			return new ScimUserView(user, null);
		}
		List<ScimUserGroupView> groups = findUserGroups(principal, user.id());
		return new ScimUserView(user, groups);
	}

	public List<ScimUserGroupView> findUserGroups(ScimPrincipal principal, UUID userId) {
		return this.queryRepository.findGroupsForUsers(
				principal.realmId(),
				principal.organizationId(),
				List.of(userId)
		).getOrDefault(userId, List.of());
	}

	public User getUser(ScimPrincipal principal, String rawUserId) {
		UUID userId = tryParseUuid(rawUserId);
		if (userId == null) {
			throw ScimException.notFound("User not found: " + rawUserId);
		}
		User user = this.userService.findById(principal.realmId(), userId)
				.orElseThrow(() -> ScimException.notFound("User not found: " + rawUserId));
		if (principal.isOrganizationScoped()
				&& !this.queryRepository.isUserInOrganization(principal.realmId(), principal.organizationId(), userId)) {
			throw ScimException.notFound("User not found: " + rawUserId);
		}
		return user;
	}

	@Transactional
	public User createUser(
			ScimPrincipal principal,
			ScimUserInput input,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		UUID realmId = principal.realmId();
		boolean active = input.active() != null ? input.active() : true;
		User created;
		try {
			created = this.userService.createScimUser(
					realmId,
					input.userName(),
					input.email(),
					input.firstName(),
					input.lastName(),
					input.externalId(),
					active
			);
		}
		catch (UserAlreadyExistsException ex) {
			throw ScimException.uniqueness(ex.getMessage());
		}
		catch (IllegalArgumentException ex) {
			throw ScimException.invalidValue(ex.getMessage());
		}

		if (principal.isOrganizationScoped()) {
			this.organizationService.addMember(realmId, principal.organizationId(), created.id());
			recordAudit(
					principal,
					AuditAction.ORGANIZATION_MEMBER_ADDED,
					"ORGANIZATION",
					principal.organizationId().toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal, "userId=" + created.id() + ", username=" + created.username())
			);
		}

		recordAudit(
				principal,
				AuditAction.USER_CREATED,
				"USER",
				created.id().toString(),
				ipAddress,
				userAgent,
				buildAuditDetails(principal, "username=" + created.username())
		);
		return created;
	}

	@Transactional
	public User replaceUser(
			ScimPrincipal principal,
			String rawUserId,
			ScimUserInput input,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		User existing = getUser(principal, rawUserId);
		boolean targetActive = input.active() != null ? input.active() : existing.enabled();
		return applyUserUpdate(
				principal,
				existing,
				input.userName(),
				input.email(),
				input.firstName(),
				input.lastName(),
				input.externalId(),
				targetActive,
				true,
				ipAddress,
				userAgent
		);
	}

	@Transactional
	public User patchUser(
			ScimPrincipal principal,
			String rawUserId,
			List<ScimUserPatchAction> actions,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		User existing = getUser(principal, rawUserId);
		String nextUsername = existing.username();
		String nextEmail = existing.email();
		String nextFirstName = existing.firstName();
		String nextLastName = existing.lastName();
		String nextExternalId = existing.scimExternalId();
		boolean nextActive = existing.enabled();

		for (ScimUserPatchAction action : actions) {
			switch (action) {
				case ScimUserPatchAction.SetUserName set -> nextUsername = set.value();
				case ScimUserPatchAction.SetExternalId set -> nextExternalId = set.value();
				case ScimUserPatchAction.SetEmail set -> nextEmail = set.value();
				case ScimUserPatchAction.SetGivenName set -> nextFirstName = set.value();
				case ScimUserPatchAction.SetFamilyName set -> nextLastName = set.value();
				case ScimUserPatchAction.SetFormattedName set -> {
					ParsedName parsed = ParsedName.splitFormatted(set.value());
					nextFirstName = parsed.firstName();
					nextLastName = parsed.lastName();
				}
				case ScimUserPatchAction.ClearName ignored -> {
					nextFirstName = null;
					nextLastName = null;
				}
				case ScimUserPatchAction.SetActive set -> nextActive = set.value();
			}
		}

		boolean profileChanged = !Objects.equals(existing.username(), nextUsername)
				|| !Objects.equals(existing.email(), nextEmail)
				|| !Objects.equals(existing.firstName(), nextFirstName)
				|| !Objects.equals(existing.lastName(), nextLastName)
				|| !Objects.equals(existing.scimExternalId(), nextExternalId);

		return applyUserUpdate(
				principal,
				existing,
				nextUsername,
				nextEmail,
				nextFirstName,
				nextLastName,
				nextExternalId,
				nextActive,
				profileChanged,
				ipAddress,
				userAgent
		);
	}

	@Transactional
	public void deleteUser(
			ScimPrincipal principal,
			String rawUserId,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		User existing = getUser(principal, rawUserId);
		UUID realmId = principal.realmId();

		// Always revoke active sessions, OAuth2 tokens, trusted devices, and enqueue Back-Channel Logout first.
		int revokedSessions = this.userSessionService.revokeAllUserSessions(realmId, existing.id());
		this.trustedDeviceService.revokeAllDevices(realmId, existing.id());

		if (principal.isOrganizationScoped()) {
			UUID orgId = principal.organizationId();
			boolean belongsToOtherOrgs = this.queryRepository.belongsToOtherOrganizations(realmId, orgId, existing.id());
			this.organizationService.removeMember(realmId, orgId, existing.id());
			recordAudit(
					principal,
					AuditAction.ORGANIZATION_MEMBER_REMOVED,
					"ORGANIZATION",
					orgId.toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal,
							"userId=" + existing.id()
									+ ", username=" + existing.username()
									+ ", multiOrgPreserved=" + belongsToOtherOrgs)
			);
			if (belongsToOtherOrgs) {
				// Safe cross-org semantics: preserve user account for their other organizations.
				recordAudit(
						principal,
						AuditAction.USER_SESSIONS_REVOKED,
						"USER",
						existing.id().toString(),
						ipAddress,
						userAgent,
						buildAuditDetails(principal,
								"username=" + existing.username()
										+ ", reason=scim_org_delete_unlink"
										+ ", sessionsRevoked=" + revokedSessions)
				);
				return;
			}
		}

		this.credentialService.deleteAllForUser(realmId, existing.id());
		this.userService.delete(realmId, existing.id());
		recordAudit(
				principal,
				AuditAction.USER_DELETED,
				"USER",
				existing.id().toString(),
				ipAddress,
				userAgent,
				buildAuditDetails(principal,
						"username=" + existing.username() + ", sessionsRevoked=" + revokedSessions)
		);
	}

	private User applyUserUpdate(
			ScimPrincipal principal,
			User existing,
			String nextUsername,
			@Nullable String nextEmail,
			@Nullable String nextFirstName,
			@Nullable String nextLastName,
			@Nullable String nextExternalId,
			boolean targetActive,
			boolean profileChanged,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		UUID realmId = principal.realmId();
		boolean deactivating = existing.enabled() && !targetActive;
		boolean reactivating = !existing.enabled() && targetActive;

		User current = existing;
		int revokedSessions = 0;

		// Run deprovisioning kill-switch before mutating username so OAuth2 authorizations keyed by
		// existing.username() are deterministically revoked and Back-Channel Logout notifications enqueue cleanly.
		if (deactivating) {
			current = this.userService.setEnabled(realmId, current.id(), false);
			revokedSessions = this.userSessionService.revokeAllUserSessions(realmId, current.id());
			this.trustedDeviceService.revokeAllDevices(realmId, current.id());
		}

		if (profileChanged) {
			try {
				current = this.userService.updateScimUser(
						realmId,
						current.id(),
						nextUsername,
						nextEmail,
						nextFirstName,
						nextLastName,
						nextExternalId
				);
			}
			catch (UserAlreadyExistsException ex) {
				throw ScimException.uniqueness(ex.getMessage());
			}
			catch (UserNotFoundException ex) {
				throw ScimException.notFound(ex.getMessage());
			}
			catch (IllegalArgumentException ex) {
				throw ScimException.invalidValue(ex.getMessage());
			}
			recordAudit(
					principal,
					AuditAction.USER_UPDATED,
					"USER",
					current.id().toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal, "username=" + current.username())
			);
		}

		if (deactivating) {
			recordAudit(
					principal,
					AuditAction.USER_DISABLED,
					"USER",
					current.id().toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal,
							"username=" + current.username() + ", sessionsRevoked=" + revokedSessions)
			);
			recordAudit(
					principal,
					AuditAction.USER_SESSIONS_REVOKED,
					"USER",
					current.id().toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal,
							"username=" + current.username()
									+ ", reason=scim_deprovision"
									+ ", sessionsRevoked=" + revokedSessions)
			);
		}
		else if (reactivating) {
			current = this.userService.setEnabled(realmId, current.id(), true);
			recordAudit(
					principal,
					AuditAction.USER_ENABLED,
					"USER",
					current.id().toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal, "username=" + current.username())
			);
		}

		return current;
	}

	private void recordAudit(
			ScimPrincipal principal,
			AuditAction action,
			String targetType,
			String targetId,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			String details
	) {
		this.auditLogService.record(
				principal.realmId(),
				null,
				principal.actorLabel(),
				action,
				targetType,
				targetId,
				ipAddress,
				userAgent,
				details
		);
	}

	private static String buildAuditDetails(ScimPrincipal principal, String extra) {
		StringBuilder sb = new StringBuilder();
		sb.append("source=scim, tokenId=").append(principal.tokenId());
		if (principal.isOrganizationScoped()) {
			sb.append(", organizationId=").append(principal.organizationId());
		}
		if (extra != null && !extra.isBlank()) {
			sb.append(", ").append(extra);
		}
		return sb.toString();
	}

	private static @Nullable UUID tryParseUuid(@Nullable String raw) {
		if (raw == null || raw.length() != 36) {
			return null;
		}
		try {
			return UUID.fromString(raw);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

}
