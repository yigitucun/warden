package com.yigitucun.warden.scim.application;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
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
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userlifecycle.application.UserLifecycleService;
import com.yigitucun.warden.userlifecycle.application.UserLifecycleService.UserStatusChangeResult;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * SCIM 2.0 {@code /Users} lifecycle application service with strict realm/organization isolation
 * and immediate deprovisioning (session revocation, OAuth2 token revocation, Back-Channel Logout,
 * trusted-device revocation, and audit/webhook emission).
 *
 * <p>For organization-scoped tokens operating on multi-org or realm-privileged users:
 * <ul>
 *   <li>Global login identity mutations ({@code userName}, {@code email}) are rejected with RFC 7644
 *       HTTP {@code 403 Forbidden} to prevent cross-org account takeover.</li>
 *   <li>Deactivation ({@code active=false}) and deletion unlink the user from the caller's
 *       organization without globally disabling the user or wiping sessions/trusted devices held
 *       in other organizations.</li>
 *   <li>Uniqueness conflicts ({@code 409 uniqueness}) return a generic detail message so out-of-org
 *       attributes cannot be enumerated by field name.</li>
 * </ul>
 */
@Service
@Transactional(readOnly = true)
public class ScimUserService {

	private static final String GENERIC_USER_UNIQUENESS_DETAIL =
			"A user with a conflicting unique attribute already exists.";

	private final UserService userService;
	private final ScimUserQueryRepository queryRepository;
	private final OrganizationService organizationService;
	private final UserLifecycleService userLifecycleService;
	private final AuditLogService auditLogService;

	public ScimUserService(
			UserService userService,
			ScimUserQueryRepository queryRepository,
			OrganizationService organizationService,
			UserLifecycleService userLifecycleService,
			AuditLogService auditLogService
	) {
		this.userService = userService;
		this.queryRepository = queryRepository;
		this.organizationService = organizationService;
		this.userLifecycleService = userLifecycleService;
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
			throw ScimException.uniqueness(resolveUniquenessDetail(principal, ex));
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

		if (principal.isOrganizationScoped()) {
			UUID orgId = principal.organizationId();
			boolean sharedOutsideOrg = this.queryRepository.isSharedOutsideOrganization(realmId, orgId, existing.id());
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
									+ ", multiOrgPreserved=" + sharedOutsideOrg)
			);
			if (sharedOutsideOrg) {
				// Safe cross-org semantics: preserve user account, active sessions, OAuth2 tokens,
				// and trusted devices for their other organizations or realm-level roles.
				return;
			}
		}

		int revokedSessions = this.userLifecycleService.deleteUser(realmId, existing.id());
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

		boolean sharedOutsideOrg = principal.isOrganizationScoped()
				&& this.queryRepository.isSharedOutsideOrganization(realmId, principal.organizationId(), existing.id());
		if (sharedOutsideOrg) {
			String normalizedNextUsername = nextUsername != null ? nextUsername.trim() : "";
			String normalizedNextEmail = normalizeEmailForComparison(nextEmail);
			boolean usernameChanged = !existing.username().equalsIgnoreCase(normalizedNextUsername);
			boolean emailChanged = !Objects.equals(existing.email(), normalizedNextEmail);
			if (usernameChanged || emailChanged) {
				throw ScimException.forbidden(
						"Organization-scoped SCIM tokens cannot modify userName or email for a shared user.");
			}
			if (reactivating) {
				throw ScimException.forbidden(
						"Organization-scoped SCIM tokens cannot re-enable a globally disabled shared user.");
			}
			if (deactivating) {
				UUID orgId = principal.organizationId();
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
										+ ", reason=scim_org_deactivate_unlink"
										+ ", multiOrgPreserved=true")
				);
				// Return an org-scoped representation reflecting inactive status in this organization
				// while preserving the user's persisted enabled status for other organizations.
				return existing.withEnabled(false, existing.updatedAt());
			}
			// Preserve exact existing identity fields when org-scoped PUT echoes a case variant.
			nextUsername = existing.username();
			nextEmail = existing.email();
			profileChanged = !Objects.equals(existing.firstName(), normalizeOptionalText(nextFirstName))
					|| !Objects.equals(existing.lastName(), normalizeOptionalText(nextLastName))
					|| !Objects.equals(existing.scimExternalId(), normalizeOptionalText(nextExternalId));
		}

		User current = existing;
		int revokedSessions = 0;

		// Run deprovisioning kill-switch before mutating username so OAuth2 authorizations keyed by
		// existing.username() are deterministically revoked and Back-Channel Logout notifications enqueue cleanly.
		if (deactivating) {
			UserStatusChangeResult statusResult = this.userLifecycleService.setUserEnabled(realmId, current.id(), false);
			current = statusResult.user();
			revokedSessions = statusResult.revokedSessions();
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
				throw ScimException.uniqueness(resolveUniquenessDetail(principal, ex));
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
			current = this.userLifecycleService.setUserEnabled(realmId, current.id(), true).user();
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

	private static String resolveUniquenessDetail(ScimPrincipal principal, UserAlreadyExistsException ex) {
		return principal.isOrganizationScoped() ? GENERIC_USER_UNIQUENESS_DETAIL : ex.getMessage();
	}

	private static @Nullable String normalizeEmailForComparison(@Nullable String email) {
		if (email == null || email.isBlank()) {
			return null;
		}
		return email.trim().toLowerCase(Locale.ROOT);
	}

	private static @Nullable String normalizeOptionalText(@Nullable String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		return value.trim();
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
