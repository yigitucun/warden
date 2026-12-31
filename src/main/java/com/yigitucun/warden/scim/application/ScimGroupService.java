package com.yigitucun.warden.scim.application;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.group.application.GroupAlreadyExistsException;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupInput;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupMemberView;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupPage;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupView;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimFilter;
import com.yigitucun.warden.scim.domain.ScimGroupPatchAction;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import com.yigitucun.warden.scim.infrastructure.ScimGroupQueryRepository;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * SCIM 2.0 {@code /Groups} lifecycle application service with strict realm/organization isolation,
 * zero-N+1 member batch loading, clean membership diffs, and safe multi-org delete semantics.
 */
@Service
@Transactional(readOnly = true)
public class ScimGroupService {

	private static final String GENERIC_GROUP_UNIQUENESS_DETAIL =
			"A group with a conflicting unique attribute already exists.";

	private final GroupService groupService;
	private final ScimGroupQueryRepository queryRepository;
	private final OrganizationService organizationService;
	private final AuditLogService auditLogService;

	public ScimGroupService(
			GroupService groupService,
			ScimGroupQueryRepository queryRepository,
			OrganizationService organizationService,
			AuditLogService auditLogService
	) {
		this.groupService = groupService;
		this.queryRepository = queryRepository;
		this.organizationService = organizationService;
		this.auditLogService = auditLogService;
	}

	public ScimGroupPage listGroups(
			ScimPrincipal principal,
			@Nullable String rawFilter,
			@Nullable Integer startIndexParam,
			@Nullable Integer countParam,
			boolean excludeMembers
	) {
		ScimFilter filter = ScimFilterParser.parseGroupFilter(rawFilter);
		int startIndex = (startIndexParam == null || startIndexParam < 1)
				? ScimConstants.DEFAULT_START_INDEX
				: startIndexParam;
		int count = (countParam == null)
				? ScimConstants.DEFAULT_COUNT
				: Math.clamp(countParam, 0, ScimConstants.MAX_COUNT);

		long totalResults = this.queryRepository.countGroups(
				principal.realmId(),
				principal.organizationId(),
				filter
		);
		long offsetLong = (long) startIndex - 1L;
		if (count == 0 || totalResults == 0 || offsetLong >= totalResults || offsetLong > Integer.MAX_VALUE) {
			return new ScimGroupPage(List.of(), excludeMembers ? null : Map.of(), totalResults, startIndex);
		}
		List<Group> groups = this.queryRepository.findGroups(
				principal.realmId(),
				principal.organizationId(),
				filter,
				count,
				(int) offsetLong
		);
		Map<UUID, List<ScimGroupMemberView>> membersByGroupId = null;
		if (!excludeMembers && !groups.isEmpty()) {
			List<UUID> groupIds = groups.stream().map(Group::id).toList();
			membersByGroupId = this.queryRepository.findMembersForGroups(
					principal.realmId(),
					principal.organizationId(),
					groupIds
			);
		}
		return new ScimGroupPage(groups, membersByGroupId, totalResults, startIndex);
	}

	public ScimGroupView getGroup(ScimPrincipal principal, String rawGroupId, boolean excludeMembers) {
		Group group = getGroupEntity(principal, rawGroupId);
		if (excludeMembers) {
			return new ScimGroupView(group, null);
		}
		List<ScimGroupMemberView> members = loadMembersInScope(principal, group.id());
		return new ScimGroupView(group, members);
	}

	@Transactional
	public ScimGroupView createGroup(
			ScimPrincipal principal,
			ScimGroupInput input,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		UUID realmId = principal.realmId();
		Map<UUID, String> validatedMembers = validateAndResolveMembers(principal, input.memberValues());

		Group created;
		try {
			created = this.groupService.createScimGroup(realmId, input.displayName(), input.externalId());
		}
		catch (GroupAlreadyExistsException ex) {
			throw ScimException.uniqueness(resolveUniquenessDetail(principal, ex));
		}
		catch (IllegalArgumentException ex) {
			throw ScimException.invalidValue(ex.getMessage());
		}

		if (principal.isOrganizationScoped()) {
			this.organizationService.linkGroup(realmId, principal.organizationId(), created.id());
			recordAudit(
					principal,
					AuditAction.ORGANIZATION_GROUP_LINKED,
					"ORGANIZATION",
					principal.organizationId().toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal, "groupId=" + created.id() + ", groupName=" + created.name())
			);
		}

		recordAudit(
				principal,
				AuditAction.GROUP_CREATED,
				"GROUP",
				created.id().toString(),
				ipAddress,
				userAgent,
				buildAuditDetails(principal, "name=" + created.name())
		);

		for (Map.Entry<UUID, String> memberEntry : validatedMembers.entrySet()) {
			UUID userId = memberEntry.getKey();
			if (this.groupService.addMemberIfAbsent(realmId, created.id(), userId)) {
				recordAudit(
						principal,
						AuditAction.GROUP_MEMBER_ADDED,
						"GROUP",
						created.id().toString(),
						ipAddress,
						userAgent,
						buildAuditDetails(principal,
								"groupName=" + created.name()
										+ ", userId=" + userId
										+ ", username=" + memberEntry.getValue())
				);
			}
		}

		List<ScimGroupMemberView> members = validatedMembers.isEmpty()
				? List.of()
				: loadMembersInScope(principal, created.id());
		return new ScimGroupView(created, members);
	}

	@Transactional
	public ScimGroupView replaceGroup(
			ScimPrincipal principal,
			String rawGroupId,
			ScimGroupInput input,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		Group existing = getGroupEntity(principal, rawGroupId);
		Map<UUID, String> desiredMembers = validateAndResolveMembers(principal, input.memberValues());

		Group current = updateGroupMetadataIfChanged(
				principal,
				existing,
				input.displayName(),
				input.externalId(),
				ipAddress,
				userAgent
		);

		Set<UUID> currentInScope = this.queryRepository.findMemberIdsInScope(
				principal.realmId(),
				principal.organizationId(),
				current.id()
		);
		applyMembershipDiff(
				principal,
				current,
				currentInScope,
				desiredMembers.keySet(),
				desiredMembers,
				ipAddress,
				userAgent
		);

		List<ScimGroupMemberView> members = loadMembersInScope(principal, current.id());
		return new ScimGroupView(current, members);
	}

	@Transactional
	public ScimGroupView patchGroup(
			ScimPrincipal principal,
			String rawGroupId,
			List<ScimGroupPatchAction> actions,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		Group existing = getGroupEntity(principal, rawGroupId);

		// Pre-validate all added/replaced member IDs upfront so invalid or out-of-scope users fail cleanly with 400.
		List<String> candidateAdditions = new ArrayList<>();
		for (ScimGroupPatchAction action : actions) {
			if (action instanceof ScimGroupPatchAction.AddMembers add) {
				candidateAdditions.addAll(add.memberValues());
			}
			else if (action instanceof ScimGroupPatchAction.ReplaceMembers replace) {
				candidateAdditions.addAll(replace.memberValues());
			}
		}
		Map<UUID, String> validatedUsernames = validateAndResolveMembers(principal, candidateAdditions);

		Set<UUID> currentInScope = this.queryRepository.findMemberIdsInScope(
				principal.realmId(),
				principal.organizationId(),
				existing.id()
		);

		String nextDisplayName = existing.name();
		String nextExternalId = existing.scimExternalId();
		Set<UUID> workingMembers = new LinkedHashSet<>(currentInScope);

		for (ScimGroupPatchAction action : actions) {
			switch (action) {
				case ScimGroupPatchAction.SetDisplayName set -> nextDisplayName = set.value();
				case ScimGroupPatchAction.SetExternalId set -> nextExternalId = set.value();
				case ScimGroupPatchAction.AddMembers add -> {
					for (String rawId : add.memberValues()) {
						workingMembers.add(UUID.fromString(rawId));
					}
				}
				case ScimGroupPatchAction.RemoveMembers remove -> {
					for (String rawId : remove.memberValues()) {
						UUID parsedId = tryParseUuid(rawId);
						if (parsedId != null) {
							workingMembers.remove(parsedId);
						}
					}
				}
				case ScimGroupPatchAction.ClearMembers ignored -> workingMembers.clear();
				case ScimGroupPatchAction.ReplaceMembers replace -> {
					workingMembers.clear();
					for (String rawId : replace.memberValues()) {
						workingMembers.add(UUID.fromString(rawId));
					}
				}
			}
		}

		Group current = updateGroupMetadataIfChanged(
				principal,
				existing,
				nextDisplayName,
				nextExternalId,
				ipAddress,
				userAgent
		);

		applyMembershipDiff(
				principal,
				current,
				currentInScope,
				workingMembers,
				validatedUsernames,
				ipAddress,
				userAgent
		);

		List<ScimGroupMemberView> members = loadMembersInScope(principal, current.id());
		return new ScimGroupView(current, members);
	}

	@Transactional
	public void deleteGroup(
			ScimPrincipal principal,
			String rawGroupId,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		Group existing = getGroupEntity(principal, rawGroupId);
		UUID realmId = principal.realmId();

		if (principal.isOrganizationScoped()) {
			UUID orgId = principal.organizationId();
			boolean sharedOutsideOrg = isGroupSharedOutsideOrganization(realmId, orgId, existing.id());
			this.organizationService.unlinkGroup(realmId, orgId, existing.id());
			recordAudit(
					principal,
					AuditAction.ORGANIZATION_GROUP_UNLINKED,
					"ORGANIZATION",
					orgId.toString(),
					ipAddress,
					userAgent,
					buildAuditDetails(principal,
							"groupId=" + existing.id()
									+ ", groupName=" + existing.name()
									+ ", multiOrgPreserved=" + sharedOutsideOrg)
			);
			if (sharedOutsideOrg) {
				// Safe cross-org semantics: preserve group for its other organizations or out-of-org members.
				return;
			}
		}

		this.groupService.delete(realmId, existing.id());
		recordAudit(
				principal,
				AuditAction.GROUP_DELETED,
				"GROUP",
				existing.id().toString(),
				ipAddress,
				userAgent,
				buildAuditDetails(principal, "name=" + existing.name())
		);
	}

	private Group getGroupEntity(ScimPrincipal principal, String rawGroupId) {
		UUID groupId = tryParseUuid(rawGroupId);
		if (groupId == null) {
			throw ScimException.notFound("Group not found: " + rawGroupId);
		}
		Group group = this.groupService.findById(principal.realmId(), groupId)
				.orElseThrow(() -> ScimException.notFound("Group not found: " + rawGroupId));
		if (principal.isOrganizationScoped()
				&& !this.queryRepository.isGroupLinkedToOrganization(
						principal.realmId(), principal.organizationId(), groupId)) {
			throw ScimException.notFound("Group not found: " + rawGroupId);
		}
		return group;
	}

	private Group updateGroupMetadataIfChanged(
			ScimPrincipal principal,
			Group existing,
			String nextDisplayName,
			@Nullable String nextExternalId,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		String normalizedDisplayName = nextDisplayName != null ? nextDisplayName.trim() : null;
		String normalizedExternalId = (nextExternalId == null || nextExternalId.isBlank())
				? null
				: nextExternalId.trim();
		boolean changed = !Objects.equals(existing.name(), normalizedDisplayName)
				|| !Objects.equals(existing.scimExternalId(), normalizedExternalId);
		if (!changed) {
			return existing;
		}
		if (principal.isOrganizationScoped()
				&& isGroupSharedOutsideOrganization(principal.realmId(), principal.organizationId(), existing.id())) {
			throw ScimException.forbidden(
					"Organization-scoped SCIM tokens cannot modify displayName or externalId of a shared group.");
		}
		Group updated;
		try {
			updated = this.groupService.updateScimGroup(
					principal.realmId(),
					existing.id(),
					nextDisplayName,
					nextExternalId
			);
		}
		catch (GroupAlreadyExistsException ex) {
			throw ScimException.uniqueness(resolveUniquenessDetail(principal, ex));
		}
		catch (GroupNotFoundException ex) {
			throw ScimException.notFound(ex.getMessage());
		}
		catch (IllegalArgumentException ex) {
			throw ScimException.invalidValue(ex.getMessage());
		}

		recordAudit(
				principal,
				AuditAction.GROUP_UPDATED,
				"GROUP",
				updated.id().toString(),
				ipAddress,
				userAgent,
				buildAuditDetails(principal, "name=" + updated.name())
		);
		return updated;
	}

	private boolean isGroupSharedOutsideOrganization(UUID realmId, UUID organizationId, UUID groupId) {
		return this.queryRepository.isGroupLinkedToOtherOrganizations(realmId, organizationId, groupId)
				|| this.queryRepository.hasMembersOutsideOrganization(realmId, organizationId, groupId);
	}

	private static String resolveUniquenessDetail(ScimPrincipal principal, GroupAlreadyExistsException ex) {
		return principal.isOrganizationScoped() ? GENERIC_GROUP_UNIQUENESS_DETAIL : ex.getMessage();
	}

	private void applyMembershipDiff(
			ScimPrincipal principal,
			Group group,
			Set<UUID> currentInScope,
			Set<UUID> targetInScope,
			Map<UUID, String> knownUsernames,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		UUID realmId = principal.realmId();

		for (UUID userId : targetInScope) {
			if (!currentInScope.contains(userId)) {
				if (this.groupService.addMemberIfAbsent(realmId, group.id(), userId)) {
					String username = knownUsernames.get(userId);
					String extra = "groupName=" + group.name() + ", userId=" + userId
							+ (username != null ? ", username=" + username : "");
					recordAudit(
							principal,
							AuditAction.GROUP_MEMBER_ADDED,
							"GROUP",
							group.id().toString(),
							ipAddress,
							userAgent,
							buildAuditDetails(principal, extra)
					);
				}
			}
		}

		for (UUID userId : currentInScope) {
			if (!targetInScope.contains(userId)) {
				if (this.groupService.removeMemberIfPresent(realmId, group.id(), userId)) {
					recordAudit(
							principal,
							AuditAction.GROUP_MEMBER_REMOVED,
							"GROUP",
							group.id().toString(),
							ipAddress,
							userAgent,
							buildAuditDetails(principal, "groupName=" + group.name() + ", userId=" + userId)
					);
				}
			}
		}
	}

	private Map<UUID, String> validateAndResolveMembers(ScimPrincipal principal, Collection<String> rawValues) {
		if (rawValues == null || rawValues.isEmpty()) {
			return Map.of();
		}
		LinkedHashSet<UUID> parsedIds = new LinkedHashSet<>();
		for (String raw : rawValues) {
			UUID parsed = tryParseUuid(raw);
			if (parsed == null) {
				throw ScimException.invalidValue("Invalid or unknown group member: " + raw);
			}
			parsedIds.add(parsed);
		}
		Map<UUID, String> foundInScope = this.queryRepository.findExistingUsernamesInScope(
				principal.realmId(),
				principal.organizationId(),
				parsedIds
		);
		Map<UUID, String> ordered = new LinkedHashMap<>();
		for (UUID id : parsedIds) {
			String username = foundInScope.get(id);
			if (username == null) {
				// Identical error for non-existent and out-of-org users (zero cross-org enumeration).
				throw ScimException.invalidValue("Invalid or unknown group member: " + id);
			}
			ordered.put(id, username);
		}
		return ordered;
	}

	private List<ScimGroupMemberView> loadMembersInScope(ScimPrincipal principal, UUID groupId) {
		return this.queryRepository.findMembersForGroups(
				principal.realmId(),
				principal.organizationId(),
				List.of(groupId)
		).getOrDefault(groupId, List.of());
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
