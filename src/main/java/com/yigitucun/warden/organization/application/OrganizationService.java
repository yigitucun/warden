package com.yigitucun.warden.organization.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.client.application.ClientIdentityProviderSummary;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.organization.application.OrganizationApplicationsView.OrganizationApplicationItem;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView.OrganizationIdpConnectionView;
import com.yigitucun.warden.organization.application.OrganizationM2mView.OrganizationM2mClientItem;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationMetadataEntry;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.organization.infrastructure.OrganizationConnectionRepository;
import com.yigitucun.warden.organization.infrastructure.OrganizationQueryRepository;
import com.yigitucun.warden.organization.infrastructure.OrganizationQueryRepository.OrganizationGroupRow;
import com.yigitucun.warden.organization.infrastructure.OrganizationQueryRepository.OrganizationMemberRow;
import com.yigitucun.warden.organization.infrastructure.OrganizationRepository;
import com.yigitucun.warden.organization.infrastructure.OrganizationRoleRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class OrganizationService implements OrganizationLookup {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int DEFAULT_CANDIDATE_LIMIT = 25;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_CANDIDATE_LIMIT = 50;
	private static final int PUBLIC_ID_RANDOM_LENGTH = 16;
	private static final int MAX_PUBLIC_ID_ATTEMPTS = 8;
	private static final String PUBLIC_ID_PREFIX = "org_";
	private static final char[] BASE62_ALPHABET =
			"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".toCharArray();
	private static final Pattern NAME_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{0,63}$");
	private static final Pattern PUBLIC_ID_PATTERN = Pattern.compile("^org_[0-9A-Za-z]{16}$");

	private final OrganizationRepository organizationRepository;
	private final OrganizationQueryRepository queryRepository;
	private final OrganizationRoleRepository roleRepository;
	private final OrganizationConnectionRepository connectionRepository;
	private final RealmService realmService;
	private final UserService userService;
	private final GroupService groupService;
	private final OAuth2ClientService clientService;
	private final IdentityProviderService identityProviderService;
	private final Clock clock;
	private final SecureRandom secureRandom;

	@Autowired
	public OrganizationService(
			OrganizationRepository organizationRepository,
			OrganizationQueryRepository queryRepository,
			OrganizationRoleRepository roleRepository,
			OrganizationConnectionRepository connectionRepository,
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			OAuth2ClientService clientService,
			IdentityProviderService identityProviderService
	) {
		this(
				organizationRepository,
				queryRepository,
				roleRepository,
				connectionRepository,
				realmService,
				userService,
				groupService,
				clientService,
				identityProviderService,
				Clock.systemUTC(),
				new SecureRandom()
		);
	}

	OrganizationService(
			OrganizationRepository organizationRepository,
			OrganizationQueryRepository queryRepository,
			OrganizationRoleRepository roleRepository,
			OrganizationConnectionRepository connectionRepository,
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			OAuth2ClientService clientService,
			IdentityProviderService identityProviderService,
			Clock clock,
			SecureRandom secureRandom
	) {
		this.organizationRepository = organizationRepository;
		this.queryRepository = queryRepository;
		this.roleRepository = roleRepository;
		this.connectionRepository = connectionRepository;
		this.realmService = realmService;
		this.userService = userService;
		this.groupService = groupService;
		this.clientService = clientService;
		this.identityProviderService = identityProviderService;
		this.clock = clock;
		this.secureRandom = secureRandom;
	}

	// --- Organizations CRUD ---

	@Transactional
	public Organization create(UUID realmId, String name, String displayName) {
		requireId(realmId, "Realm ID");
		this.realmService.getById(realmId);
		String normalizedName = normalizeName(name);
		String normalizedDisplayName = normalizeDisplayName(displayName);

		if (this.organizationRepository.existsByRealmIdAndName(realmId, normalizedName)) {
			throw new OrganizationAlreadyExistsException("Organization already exists with name: " + normalizedName);
		}

		Instant timestamp = now();
		for (int attempt = 0; attempt < MAX_PUBLIC_ID_ATTEMPTS; attempt++) {
			String publicId = generatePublicId();
			if (this.organizationRepository.existsByPublicId(publicId)) {
				continue;
			}
			try {
				return this.organizationRepository.save(
						Organization.create(publicId, realmId, normalizedName, normalizedDisplayName, timestamp));
			}
			catch (DuplicateKeyException ex) {
				String message = ex.getMessage();
				if (message != null && message.contains("uq_organizations_public_id")) {
					continue;
				}
				throw new OrganizationAlreadyExistsException(
						"Organization already exists with name: " + normalizedName, ex);
			}
		}
		throw new IllegalStateException("Failed to generate a unique organization public ID");
	}

	@Transactional
	public Organization updateBasicInfo(UUID realmId, UUID orgId, String name, String displayName) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		String normalizedName = normalizeName(name);
		String normalizedDisplayName = normalizeDisplayName(displayName);

		Organization existing = getById(realmId, orgId);
		if (!Objects.equals(existing.name(), normalizedName)
				&& this.organizationRepository.existsByRealmIdAndName(realmId, normalizedName)) {
			throw new OrganizationAlreadyExistsException("Organization already exists with name: " + normalizedName);
		}

		try {
			return this.organizationRepository.save(
					existing.withBasicInfo(normalizedName, normalizedDisplayName, now()));
		}
		catch (DuplicateKeyException ex) {
			throw new OrganizationAlreadyExistsException(
					"Organization already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public Organization updateBranding(
			UUID realmId,
			UUID orgId,
			String logoUrl,
			String primaryColor,
			String pageBackgroundColor
	) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		String normalizedLogoUrl = OrganizationBrandingValidator.normalizeLogoUrl(logoUrl);
		String normalizedPrimary = OrganizationBrandingValidator.normalizeHexColor(primaryColor, "Primary color");
		String normalizedBg = OrganizationBrandingValidator.normalizeHexColor(pageBackgroundColor, "Page background color");

		Organization existing = getById(realmId, orgId);
		return this.organizationRepository.save(
				existing.withBranding(normalizedLogoUrl, normalizedPrimary, normalizedBg, now()));
	}

	@Transactional
	public void delete(UUID realmId, UUID orgId) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		Organization existing = getById(realmId, orgId);
		this.organizationRepository.deleteByRealmIdAndId(realmId, existing.id());
	}

	@Override
	public Optional<Organization> findById(UUID realmId, UUID orgId) {
		requireId(realmId, "Realm ID");
		if (orgId == null) {
			return Optional.empty();
		}
		return this.organizationRepository.findByRealmIdAndId(realmId, orgId);
	}

	@Override
	public Organization getById(UUID realmId, UUID orgId) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		return this.organizationRepository.findByRealmIdAndId(realmId, orgId)
				.orElseThrow(() -> new OrganizationNotFoundException("Organization not found: " + orgId));
	}

	@Override
	public Optional<Organization> findByIdentifier(UUID realmId, String identifier) {
		requireId(realmId, "Realm ID");
		if (identifier == null || identifier.isBlank()) {
			return Optional.empty();
		}
		String trimmed = identifier.trim();
		if (PUBLIC_ID_PATTERN.matcher(trimmed).matches()) {
			Optional<Organization> byPublicId = this.organizationRepository.findByRealmIdAndPublicId(realmId, trimmed);
			if (byPublicId.isPresent()) {
				return byPublicId;
			}
		}
		else {
			UUID parsedId = tryParseUuid(trimmed);
			if (parsedId != null) {
				Optional<Organization> byId = this.organizationRepository.findByRealmIdAndId(realmId, parsedId);
				if (byId.isPresent()) {
					return byId;
				}
			}
		}
		String normalizedSlug = trimmed.toLowerCase(Locale.ROOT);
		if (NAME_PATTERN.matcher(normalizedSlug).matches()) {
			return this.organizationRepository.findByRealmIdAndName(realmId, normalizedSlug);
		}
		return Optional.empty();
	}

	public Organization getByIdentifier(UUID realmId, String identifier) {
		return findByIdentifier(realmId, identifier)
				.orElseThrow(() -> new OrganizationNotFoundException("Organization not found: " + identifier));
	}

	public List<Organization> findAllByRealm(UUID realmId) {
		requireId(realmId, "Realm ID");
		return this.organizationRepository.findAllByRealmIdOrderByDisplayNameAscNameAsc(realmId);
	}

	public OrganizationExportSnapshot loadExportSnapshot(UUID realmId) {
		requireId(realmId, "Realm ID");
		List<Organization> organizations = this.organizationRepository
				.findAllByRealmIdOrderByDisplayNameAscNameAsc(realmId);
		if (organizations.isEmpty()) {
			return OrganizationExportSnapshot.empty();
		}
		Map<UUID, Map<String, String>> metadataByOrg = this.queryRepository.findAllMetadataByRealm(realmId);
		Map<UUID, List<OrganizationRole>> rolesByOrg = this.queryRepository.findAllRolesByRealm(realmId);
		Map<UUID, List<OrganizationQueryRepository.OrganizationLinkedGroupNameRow>> linkedGroupsByOrg =
				this.queryRepository.findAllLinkedGroupNamesByRealm(realmId);
		Map<OrganizationQueryRepository.OrganizationGroupKey, List<String>> roleNamesByOrgGroup =
				this.queryRepository.findAllLinkedGroupRoleNamesByRealm(realmId);
		Map<UUID, List<OrganizationExportGroup>> exportGroupsByOrg = new LinkedHashMap<>();
		for (Map.Entry<UUID, List<OrganizationQueryRepository.OrganizationLinkedGroupNameRow>> entry
				: linkedGroupsByOrg.entrySet()) {
			List<OrganizationExportGroup> groups = new ArrayList<>(entry.getValue().size());
			for (OrganizationQueryRepository.OrganizationLinkedGroupNameRow row : entry.getValue()) {
				List<String> roleNames = roleNamesByOrgGroup.getOrDefault(
						new OrganizationQueryRepository.OrganizationGroupKey(row.organizationId(), row.groupId()),
						List.of()
				);
				groups.add(new OrganizationExportGroup(row.groupName(), roleNames));
			}
			exportGroupsByOrg.put(entry.getKey(), List.copyOf(groups));
		}
		Map<UUID, List<OrganizationConnection>> connectionsByOrg =
				this.queryRepository.findAllConnectionsByRealm(realmId);
		Map<UUID, Set<UUID>> applicationIdsByOrg =
				this.queryRepository.findAllLinkedApplicationIdsByRealm(realmId);
		Map<UUID, Set<UUID>> m2mClientIdsByOrg =
				this.queryRepository.findAllGrantedM2mClientIdsByRealm(realmId);
		Map<UUID, List<OrganizationDomain>> domainsByOrg =
				this.queryRepository.findAllDomainsByRealm(realmId);
		return new OrganizationExportSnapshot(
				organizations,
				metadataByOrg,
				rolesByOrg,
				exportGroupsByOrg,
				connectionsByOrg,
				applicationIdsByOrg,
				m2mClientIdsByOrg,
				domainsByOrg
		);
	}

	public record OrganizationExportGroup(String groupName, List<String> orgRoleNames) {
	}

	public record OrganizationExportSnapshot(
			List<Organization> organizations,
			Map<UUID, Map<String, String>> metadataByOrg,
			Map<UUID, List<OrganizationRole>> rolesByOrg,
			Map<UUID, List<OrganizationExportGroup>> linkedGroupsByOrg,
			Map<UUID, List<OrganizationConnection>> connectionsByOrg,
			Map<UUID, Set<UUID>> applicationClientIdsByOrg,
			Map<UUID, Set<UUID>> m2mClientIdsByOrg,
			Map<UUID, List<OrganizationDomain>> domainsByOrg
	) {

		public OrganizationExportSnapshot {
			domainsByOrg = domainsByOrg == null ? Map.of() : domainsByOrg;
		}

		public OrganizationExportSnapshot(
				List<Organization> organizations,
				Map<UUID, Map<String, String>> metadataByOrg,
				Map<UUID, List<OrganizationRole>> rolesByOrg,
				Map<UUID, List<OrganizationExportGroup>> linkedGroupsByOrg,
				Map<UUID, List<OrganizationConnection>> connectionsByOrg,
				Map<UUID, Set<UUID>> applicationClientIdsByOrg,
				Map<UUID, Set<UUID>> m2mClientIdsByOrg
		) {
			this(
					organizations,
					metadataByOrg,
					rolesByOrg,
					linkedGroupsByOrg,
					connectionsByOrg,
					applicationClientIdsByOrg,
					m2mClientIdsByOrg,
					Map.of()
			);
		}

		static OrganizationExportSnapshot empty() {
			return new OrganizationExportSnapshot(
					List.of(), Map.of(), Map.of(), Map.of(), Map.of(), Map.of(), Map.of(), Map.of());
		}

	}

	public long countByRealm(UUID realmId) {
		requireId(realmId, "Realm ID");
		return this.organizationRepository.countByRealmId(realmId);
	}

	public OrganizationPage findSummariesPage(UUID realmId, String searchQuery, int page, int pageSize) {
		requireId(realmId, "Realm ID");
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = normalizeSearchQuery(searchQuery);

		long totalItems = this.queryRepository.countByRealm(realmId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<OrganizationSummary> items = totalItems == 0
				? List.of()
				: this.queryRepository.findSummariesPageByRealm(
						realmId,
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new OrganizationPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	// --- Metadata ---

	public List<OrganizationMetadataEntry> findMetadata(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		return this.queryRepository.findMetadata(realmId, org.id());
	}

	public Map<String, String> findMetadataMap(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		return this.queryRepository.findMetadataMap(realmId, org.id());
	}

	@Transactional
	public Map<String, String> upsertMetadata(UUID realmId, UUID orgId, String key, String value) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		String normalizedKey = normalizeMetadataKey(key);
		String normalizedValue = normalizeMetadataValue(value);

		lockOrganizationOrThrow(realmId, orgId);
		boolean exists = this.queryRepository.metadataKeyExists(realmId, orgId, normalizedKey);
		if (!exists && this.queryRepository.countMetadata(realmId, orgId) >= Organization.MAX_METADATA_ENTRIES) {
			throw new OrganizationValidationException(
					"Organization metadata cannot exceed " + Organization.MAX_METADATA_ENTRIES + " entries");
		}
		this.queryRepository.upsertMetadata(realmId, orgId, normalizedKey, normalizedValue, now());
		return this.queryRepository.findMetadataMap(realmId, orgId);
	}

	@Transactional
	public boolean deleteMetadata(UUID realmId, UUID orgId, String key) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		String normalizedKey = normalizeMetadataKey(key);

		lockOrganizationOrThrow(realmId, orgId);
		return this.queryRepository.deleteMetadata(realmId, orgId, normalizedKey);
	}

	@Transactional
	public Map<String, String> replaceMetadata(UUID realmId, UUID orgId, Map<String, String> metadata) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");

		Map<String, String> normalized = new LinkedHashMap<>();
		if (metadata != null) {
			for (Map.Entry<String, String> entry : metadata.entrySet()) {
				String key = normalizeMetadataKey(entry.getKey());
				String value = normalizeMetadataValue(entry.getValue());
				if (normalized.containsKey(key)) {
					throw new OrganizationValidationException("Duplicate metadata key: " + key);
				}
				normalized.put(key, value);
			}
		}
		if (normalized.size() > Organization.MAX_METADATA_ENTRIES) {
			throw new OrganizationValidationException(
					"Organization metadata cannot exceed " + Organization.MAX_METADATA_ENTRIES + " entries");
		}

		lockOrganizationOrThrow(realmId, orgId);
		this.queryRepository.deleteAllMetadata(realmId, orgId);
		Instant timestamp = now();
		for (Map.Entry<String, String> entry : normalized.entrySet()) {
			this.queryRepository.upsertMetadata(realmId, orgId, entry.getKey(), entry.getValue(), timestamp);
		}
		return this.queryRepository.findMetadataMap(realmId, orgId);
	}

	// --- Roles ---

	@Transactional
	public OrganizationRole createRole(UUID realmId, UUID orgId, String name, String description) {
		Organization org = getById(realmId, orgId);
		String normalizedName = normalizeRoleName(name);
		String normalizedDescription = normalizeRoleDescription(description);

		if (this.roleRepository.existsByRealmIdAndOrganizationIdAndName(realmId, org.id(), normalizedName)) {
			throw new OrganizationRoleAlreadyExistsException(
					"Organization role already exists with name: " + normalizedName);
		}
		try {
			return this.roleRepository.save(
					OrganizationRole.create(realmId, org.id(), normalizedName, normalizedDescription, now()));
		}
		catch (DuplicateKeyException ex) {
			throw new OrganizationRoleAlreadyExistsException(
					"Organization role already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public OrganizationRole updateRole(UUID realmId, UUID orgId, UUID roleId, String name, String description) {
		Organization org = getById(realmId, orgId);
		OrganizationRole existing = getRoleById(realmId, org.id(), roleId);
		String normalizedName = normalizeRoleName(name);
		String normalizedDescription = normalizeRoleDescription(description);

		if (!Objects.equals(existing.name(), normalizedName)
				&& this.roleRepository.existsByRealmIdAndOrganizationIdAndName(realmId, org.id(), normalizedName)) {
			throw new OrganizationRoleAlreadyExistsException(
					"Organization role already exists with name: " + normalizedName);
		}
		try {
			return this.roleRepository.save(
					existing.withDetails(normalizedName, normalizedDescription, now()));
		}
		catch (DuplicateKeyException ex) {
			throw new OrganizationRoleAlreadyExistsException(
					"Organization role already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public void deleteRole(UUID realmId, UUID orgId, UUID roleId) {
		Organization org = getById(realmId, orgId);
		OrganizationRole existing = getRoleById(realmId, org.id(), roleId);
		this.roleRepository.deleteByRealmIdAndOrganizationIdAndId(realmId, org.id(), existing.id());
	}

	public List<OrganizationRole> findRoles(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		return this.roleRepository.findAllByRealmIdAndOrganizationIdOrderByNameAsc(realmId, org.id());
	}

	public List<OrganizationRoleSummary> findRoleSummaries(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		return this.queryRepository.findRoleSummaries(realmId, org.id());
	}

	public OrganizationRole getRoleById(UUID realmId, UUID orgId, UUID roleId) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		requireId(roleId, "Organization role ID");
		return this.roleRepository.findByRealmIdAndOrganizationIdAndId(realmId, orgId, roleId)
				.orElseThrow(() -> new OrganizationRoleNotFoundException("Organization role not found: " + roleId));
	}

	public Optional<OrganizationRole> findRoleByName(UUID realmId, UUID orgId, String name) {
		requireId(realmId, "Realm ID");
		requireId(orgId, "Organization ID");
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		return this.roleRepository.findByRealmIdAndOrganizationIdAndName(realmId, orgId, name.trim());
	}

	@Override
	public List<OrganizationRole> validateOrgRolesInOrganization(
			UUID realmId,
			UUID orgId,
			Collection<UUID> roleIds
	) {
		Organization org = getById(realmId, orgId);
		if (roleIds == null || roleIds.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<UUID> uniqueIds = new LinkedHashSet<>();
		for (UUID roleId : roleIds) {
			if (roleId == null) {
				throw new OrganizationValidationException("Organization role ID must not be null");
			}
			uniqueIds.add(roleId);
		}
		List<OrganizationRole> found = this.queryRepository.findRolesByIds(realmId, org.id(), uniqueIds);
		if (found.size() != uniqueIds.size()) {
			Set<UUID> foundIds = new HashSet<>(found.size());
			for (OrganizationRole role : found) {
				foundIds.add(role.id());
			}
			for (UUID requestedId : uniqueIds) {
				if (!foundIds.contains(requestedId)) {
					throw new OrganizationRoleNotFoundException(
							"Organization role not found in organization: " + requestedId);
				}
			}
		}
		return List.copyOf(found);
	}

	// --- Members ---

	@Override
	@Transactional
	public void ensureMemberWithOrgRoles(
			UUID realmId,
			UUID orgId,
			UUID userId,
			Collection<UUID> orgRoleIds
	) {
		Organization org = getById(realmId, orgId);
		requireId(userId, "User ID");
		User user = this.userService.getById(realmId, userId);
		List<OrganizationRole> validatedRoles = validateOrgRolesInOrganization(realmId, org.id(), orgRoleIds);

		Instant timestamp = now();
		this.queryRepository.addMember(realmId, org.id(), user.id(), timestamp);
		for (OrganizationRole role : validatedRoles) {
			this.queryRepository.addMemberRole(realmId, org.id(), user.id(), role.id(), timestamp);
		}
	}

	@Transactional
	public OrganizationMemberView addMember(UUID realmId, UUID orgId, UUID userId) {
		return addMember(realmId, orgId, userId, List.of());
	}

	@Transactional
	public OrganizationMemberView addMember(
			UUID realmId,
			UUID orgId,
			UUID userId,
			Collection<UUID> orgRoleIds
	) {
		ensureMemberWithOrgRoles(realmId, orgId, userId, orgRoleIds);
		return getMember(realmId, orgId, userId);
	}

	@Transactional
	public boolean removeMember(UUID realmId, UUID orgId, UUID userId) {
		Organization org = getById(realmId, orgId);
		requireId(userId, "User ID");
		return this.queryRepository.removeMember(realmId, org.id(), userId);
	}

	@Transactional
	public OrganizationMemberView setMemberRoles(
			UUID realmId,
			UUID orgId,
			UUID userId,
			Collection<UUID> orgRoleIds
	) {
		Organization org = getById(realmId, orgId);
		requireId(userId, "User ID");
		if (!this.queryRepository.isDirectMember(realmId, org.id(), userId)) {
			throw new UserNotFoundException("User is not a member of organization: " + userId);
		}
		List<OrganizationRole> validatedRoles = validateOrgRolesInOrganization(realmId, org.id(), orgRoleIds);
		Instant timestamp = now();
		this.queryRepository.deleteAllMemberRoles(realmId, org.id(), userId);
		for (OrganizationRole role : validatedRoles) {
			this.queryRepository.addMemberRole(realmId, org.id(), userId, role.id(), timestamp);
		}
		return getMember(realmId, org.id(), userId);
	}

	@Transactional
	public OrganizationMemberView assignMemberRole(UUID realmId, UUID orgId, UUID userId, UUID roleId) {
		Organization org = getById(realmId, orgId);
		requireId(userId, "User ID");
		if (!this.queryRepository.isDirectMember(realmId, org.id(), userId)) {
			throw new UserNotFoundException("User is not a member of organization: " + userId);
		}
		OrganizationRole role = getRoleById(realmId, org.id(), roleId);
		this.queryRepository.addMemberRole(realmId, org.id(), userId, role.id(), now());
		return getMember(realmId, org.id(), userId);
	}

	@Transactional
	public OrganizationMemberView revokeMemberRole(UUID realmId, UUID orgId, UUID userId, UUID roleId) {
		Organization org = getById(realmId, orgId);
		requireId(userId, "User ID");
		if (!this.queryRepository.isDirectMember(realmId, org.id(), userId)) {
			throw new UserNotFoundException("User is not a member of organization: " + userId);
		}
		OrganizationRole role = getRoleById(realmId, org.id(), roleId);
		this.queryRepository.removeMemberRole(realmId, org.id(), userId, role.id());
		return getMember(realmId, org.id(), userId);
	}

	public Optional<OrganizationMemberView> findMember(UUID realmId, UUID orgId, UUID userId) {
		Organization org = getById(realmId, orgId);
		if (userId == null) {
			return Optional.empty();
		}
		return this.queryRepository.findMemberRow(realmId, org.id(), userId)
				.map(row -> {
					List<OrganizationRole> direct = this.queryRepository.findDirectRolesForMember(realmId, org.id(), userId);
					List<OrganizationRole> inherited = this.queryRepository.findInheritedRolesForMember(realmId, org.id(), userId);
					return toMemberView(row, direct, inherited);
				});
	}

	public OrganizationMemberView getMember(UUID realmId, UUID orgId, UUID userId) {
		requireId(userId, "User ID");
		return findMember(realmId, orgId, userId)
				.orElseThrow(() -> new UserNotFoundException("User is not a member of organization: " + userId));
	}

	public OrganizationMemberPage findMembersPage(
			UUID realmId,
			UUID orgId,
			String searchQuery,
			int page,
			int pageSize
	) {
		Organization org = getById(realmId, orgId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = normalizeSearchQuery(searchQuery);

		long totalItems = this.queryRepository.countMembers(realmId, org.id(), normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		if (totalItems == 0) {
			return new OrganizationMemberPage(List.of(), effectivePage, safeSize, 0, 0);
		}
		List<OrganizationMemberRow> rows = this.queryRepository.findMembersPage(
				realmId, org.id(), normalizedQuery, safeSize, effectivePage * safeSize);
		List<UUID> userIds = rows.stream().map(row -> row.user().id()).toList();
		Map<UUID, List<OrganizationRole>> directByUser =
				this.queryRepository.findDirectRolesByMembers(realmId, org.id(), userIds);
		Map<UUID, List<OrganizationRole>> inheritedByUser =
				this.queryRepository.findInheritedRolesByMembers(realmId, org.id(), userIds);

		List<OrganizationMemberView> items = new ArrayList<>(rows.size());
		for (OrganizationMemberRow row : rows) {
			UUID uid = row.user().id();
			items.add(toMemberView(
					row,
					directByUser.getOrDefault(uid, List.of()),
					inheritedByUser.getOrDefault(uid, List.of())
			));
		}
		return new OrganizationMemberPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public OrganizationMemberCandidateResult searchMemberCandidates(
			UUID realmId,
			UUID orgId,
			String searchQuery,
			int limit
	) {
		Organization org = getById(realmId, orgId);
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, DEFAULT_CANDIDATE_LIMIT);
		List<User> rows = this.queryRepository.findMemberCandidates(
				realmId, org.id(), normalizeSearchQuery(searchQuery), safeLimit + 1);
		boolean hasMore = rows.size() > safeLimit;
		List<User> items = hasMore ? rows.subList(0, safeLimit) : rows;
		return new OrganizationMemberCandidateResult(items, hasMore);
	}

	public List<User> findMemberCandidates(UUID realmId, UUID orgId, String searchQuery, int limit) {
		return searchMemberCandidates(realmId, orgId, searchQuery, limit).items();
	}

	@Override
	public boolean isDirectMember(UUID realmId, UUID orgId, UUID userId) {
		if (realmId == null || orgId == null || userId == null) {
			return false;
		}
		return this.queryRepository.isDirectMember(realmId, orgId, userId);
	}

	@Override
	public boolean isEffectiveMember(UUID realmId, UUID orgId, UUID userId) {
		if (realmId == null || orgId == null || userId == null) {
			return false;
		}
		return this.queryRepository.isEffectiveMember(realmId, orgId, userId);
	}

	@Override
	public List<String> findEffectiveOrgRoleNames(UUID realmId, UUID orgId, UUID userId) {
		if (realmId == null || orgId == null || userId == null) {
			return List.of();
		}
		if (this.organizationRepository.findByRealmIdAndId(realmId, orgId).isEmpty()) {
			return List.of();
		}
		return this.queryRepository.findEffectiveOrgRoleNames(realmId, orgId, userId);
	}

	// --- Groups ---

	@Transactional
	public OrganizationGroupView linkGroup(UUID realmId, UUID orgId, UUID groupId) {
		return linkGroup(realmId, orgId, groupId, List.of());
	}

	@Transactional
	public OrganizationGroupView linkGroup(
			UUID realmId,
			UUID orgId,
			UUID groupId,
			Collection<UUID> orgRoleIds
	) {
		Organization org = getById(realmId, orgId);
		requireId(groupId, "Group ID");
		Group group = this.groupService.getById(realmId, groupId);
		List<OrganizationRole> validatedRoles = validateOrgRolesInOrganization(realmId, org.id(), orgRoleIds);

		Instant timestamp = now();
		this.queryRepository.linkGroup(realmId, org.id(), group.id(), timestamp);
		for (OrganizationRole role : validatedRoles) {
			this.queryRepository.addGroupRole(realmId, org.id(), group.id(), role.id(), timestamp);
		}
		return getGroup(realmId, org.id(), group.id());
	}

	@Transactional
	public boolean unlinkGroup(UUID realmId, UUID orgId, UUID groupId) {
		Organization org = getById(realmId, orgId);
		requireId(groupId, "Group ID");
		return this.queryRepository.unlinkGroup(realmId, org.id(), groupId);
	}

	@Transactional
	public OrganizationGroupView setGroupRoles(
			UUID realmId,
			UUID orgId,
			UUID groupId,
			Collection<UUID> orgRoleIds
	) {
		Organization org = getById(realmId, orgId);
		requireId(groupId, "Group ID");
		if (!this.queryRepository.isGroupLinked(realmId, org.id(), groupId)) {
			throw new GroupNotFoundException("Group is not linked to organization: " + groupId);
		}
		List<OrganizationRole> validatedRoles = validateOrgRolesInOrganization(realmId, org.id(), orgRoleIds);
		Instant timestamp = now();
		this.queryRepository.deleteAllGroupRoles(realmId, org.id(), groupId);
		for (OrganizationRole role : validatedRoles) {
			this.queryRepository.addGroupRole(realmId, org.id(), groupId, role.id(), timestamp);
		}
		return getGroup(realmId, org.id(), groupId);
	}

	@Transactional
	public OrganizationGroupView assignGroupRole(UUID realmId, UUID orgId, UUID groupId, UUID roleId) {
		Organization org = getById(realmId, orgId);
		requireId(groupId, "Group ID");
		if (!this.queryRepository.isGroupLinked(realmId, org.id(), groupId)) {
			throw new GroupNotFoundException("Group is not linked to organization: " + groupId);
		}
		OrganizationRole role = getRoleById(realmId, org.id(), roleId);
		this.queryRepository.addGroupRole(realmId, org.id(), groupId, role.id(), now());
		return getGroup(realmId, org.id(), groupId);
	}

	@Transactional
	public OrganizationGroupView revokeGroupRole(UUID realmId, UUID orgId, UUID groupId, UUID roleId) {
		Organization org = getById(realmId, orgId);
		requireId(groupId, "Group ID");
		if (!this.queryRepository.isGroupLinked(realmId, org.id(), groupId)) {
			throw new GroupNotFoundException("Group is not linked to organization: " + groupId);
		}
		OrganizationRole role = getRoleById(realmId, org.id(), roleId);
		this.queryRepository.removeGroupRole(realmId, org.id(), groupId, role.id());
		return getGroup(realmId, org.id(), groupId);
	}

	public List<OrganizationGroupView> findLinkedGroups(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		List<OrganizationGroupRow> rows = this.queryRepository.findLinkedGroups(realmId, org.id());
		if (rows.isEmpty()) {
			return List.of();
		}
		Map<UUID, List<OrganizationRole>> rolesByGroup =
				this.queryRepository.findRolesByLinkedGroups(realmId, org.id());
		List<OrganizationGroupView> views = new ArrayList<>(rows.size());
		for (OrganizationGroupRow row : rows) {
			views.add(new OrganizationGroupView(
					row.group(),
					row.linkedAt(),
					row.memberCount(),
					rolesByGroup.getOrDefault(row.group().id(), List.of())
			));
		}
		return List.copyOf(views);
	}

	public Optional<OrganizationGroupView> findGroup(UUID realmId, UUID orgId, UUID groupId) {
		Organization org = getById(realmId, orgId);
		if (groupId == null) {
			return Optional.empty();
		}
		return this.queryRepository.findLinkedGroupRow(realmId, org.id(), groupId)
				.map(row -> new OrganizationGroupView(
						row.group(),
						row.linkedAt(),
						row.memberCount(),
						this.queryRepository.findRolesForLinkedGroup(realmId, org.id(), groupId)
				));
	}

	public OrganizationGroupView getGroup(UUID realmId, UUID orgId, UUID groupId) {
		requireId(groupId, "Group ID");
		return findGroup(realmId, orgId, groupId)
				.orElseThrow(() -> new GroupNotFoundException("Group is not linked to organization: " + groupId));
	}

	public List<Group> findGroupCandidates(UUID realmId, UUID orgId, String searchQuery, int limit) {
		Organization org = getById(realmId, orgId);
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, MAX_CANDIDATE_LIMIT);
		return this.queryRepository.findGroupCandidates(realmId, org.id(), normalizeSearchQuery(searchQuery), safeLimit);
	}

	// --- Connections ---

	@Transactional
	public OrganizationConnection addConnection(
			UUID realmId,
			UUID orgId,
			ClientConnectionType connectionType,
			UUID idpId,
			boolean enabled
	) {
		Organization org = getById(realmId, orgId);
		if (connectionType == null) {
			throw new OrganizationValidationException("Connection type is required");
		}
		Instant timestamp = now();
		OrganizationConnection toCreate = switch (connectionType) {
			case PASSWORD -> {
				if (idpId != null) {
					throw new OrganizationValidationException("PASSWORD connection must not specify an identity provider ID");
				}
				if (this.queryRepository.findNonIdpConnection(realmId, org.id(), ClientConnectionType.PASSWORD).isPresent()) {
					throw new IllegalStateException("PASSWORD connection is already added to this organization");
				}
				yield OrganizationConnection.forPassword(realmId, org.id(), enabled, timestamp);
			}
			case PASSKEY -> {
				if (idpId != null) {
					throw new OrganizationValidationException("PASSKEY connection must not specify an identity provider ID");
				}
				Realm realm = this.realmService.getById(realmId);
				if (!realm.passkeysEnabled()) {
					throw new OrganizationValidationException(
							"Passkeys (WebAuthn) are disabled in this realm. Enable passkeys in realm settings before enabling this connection.",
							"admin.organizations.connections.error.passkeyDisabledInRealm");
				}
				if (this.queryRepository.findNonIdpConnection(realmId, org.id(), ClientConnectionType.PASSKEY).isPresent()) {
					throw new IllegalStateException("PASSKEY connection is already added to this organization");
				}
				yield OrganizationConnection.forPasskey(realmId, org.id(), enabled, timestamp);
			}
			case IDP -> {
				if (idpId == null) {
					throw new OrganizationValidationException("Identity provider ID is required for IDP connections");
				}
				IdentityProvider idp = this.identityProviderService.getById(realmId, idpId);
				if (!idp.enabled()) {
					throw new OrganizationValidationException(
							"Identity provider '" + idp.displayName() + "' is disabled in this realm. Enable it in realm settings before enabling this connection.",
							"admin.organizations.connections.error.idpDisabledInRealm",
							idp.displayName());
				}
				if (this.queryRepository.findIdpConnection(realmId, org.id(), idp.id()).isPresent()) {
					throw new IllegalStateException("Identity provider connection is already added to this organization");
				}
				yield OrganizationConnection.forIdp(realmId, org.id(), idp.id(), enabled, timestamp);
			}
		};
		try {
			return this.connectionRepository.save(toCreate);
		}
		catch (DuplicateKeyException ex) {
			throw new IllegalStateException("Connection is already added to this organization", ex);
		}
	}

	@Transactional
	public OrganizationConnection setConnectionEnabled(
			UUID realmId,
			UUID orgId,
			UUID connectionId,
			boolean enabled
	) {
		Organization org = getById(realmId, orgId);
		requireId(connectionId, "Connection ID");
		OrganizationConnection existing = this.connectionRepository
				.findByRealmIdAndOrganizationIdAndId(realmId, org.id(), connectionId)
				.orElseThrow(() -> new OrganizationNotFoundException(
						"Organization connection not found: " + connectionId));
		if (enabled) {
			if (existing.connectionType() == ClientConnectionType.PASSKEY) {
				Realm realm = this.realmService.getById(realmId);
				if (!realm.passkeysEnabled()) {
					throw new OrganizationValidationException(
							"Passkeys (WebAuthn) are disabled in this realm. Enable passkeys in realm settings before enabling this connection.",
							"admin.organizations.connections.error.passkeyDisabledInRealm");
				}
			}
			else if (existing.connectionType() == ClientConnectionType.IDP) {
				IdentityProvider idp = this.identityProviderService.getById(realmId, existing.idpId());
				if (!idp.enabled()) {
					throw new OrganizationValidationException(
							"Identity provider '" + idp.displayName() + "' is disabled in this realm. Enable it in realm settings before enabling this connection.",
							"admin.organizations.connections.error.idpDisabledInRealm",
							idp.displayName());
				}
			}
		}
		if (existing.enabled() == enabled) {
			return existing;
		}
		return this.connectionRepository.save(existing.withEnabled(enabled, now()));
	}

	@Transactional
	public void removeConnection(UUID realmId, UUID orgId, UUID connectionId) {
		Organization org = getById(realmId, orgId);
		requireId(connectionId, "Connection ID");
		OrganizationConnection existing = this.connectionRepository
				.findByRealmIdAndOrganizationIdAndId(realmId, org.id(), connectionId)
				.orElseThrow(() -> new OrganizationNotFoundException(
						"Organization connection not found: " + connectionId));
		this.connectionRepository.deleteByRealmIdAndOrganizationIdAndId(realmId, org.id(), existing.id());
	}

	public List<OrganizationConnection> findConnections(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		return this.connectionRepository.findAllByRealmIdAndOrganizationId(realmId, org.id());
	}

	@Override
	public List<OrganizationConnection> findEnabledConnections(UUID realmId, UUID orgId) {
		if (realmId == null || orgId == null) {
			return List.of();
		}
		return this.connectionRepository.findAllByRealmIdAndOrganizationIdAndEnabledTrue(realmId, orgId);
	}

	public OrganizationConnectionsView getConnectionsView(UUID realmId, UUID orgId) {
		Realm realm = this.realmService.getById(realmId);
		Organization org = getById(realmId, orgId);
		List<OrganizationConnection> rows =
				this.connectionRepository.findAllByRealmIdAndOrganizationId(realmId, org.id());
		List<IdentityProvider> allIdps = this.identityProviderService.findAllByRealm(realmId).stream()
				.sorted(Comparator.comparing(IdentityProvider::alias, String.CASE_INSENSITIVE_ORDER)
						.thenComparing(IdentityProvider::displayName, String.CASE_INSENSITIVE_ORDER))
				.toList();

		UUID passwordConnectionId = null;
		boolean passwordConfigured = false;
		boolean passwordEnabled = false;
		UUID passkeyConnectionId = null;
		boolean passkeyConfigured = false;
		boolean passkeyEnabled = false;
		Map<UUID, OrganizationConnection> idpConnectionsById = new HashMap<>();

		for (OrganizationConnection row : rows) {
			switch (row.connectionType()) {
				case PASSWORD -> {
					passwordConnectionId = row.id();
					passwordConfigured = true;
					passwordEnabled = row.enabled();
				}
				case PASSKEY -> {
					passkeyConnectionId = row.id();
					passkeyConfigured = true;
					passkeyEnabled = row.enabled();
				}
				case IDP -> {
					if (row.idpId() != null) {
						idpConnectionsById.put(row.idpId(), row);
					}
				}
			}
		}

		List<OrganizationIdpConnectionView> configuredIdps = new ArrayList<>();
		List<IdentityProvider> availableIdps = new ArrayList<>();
		for (IdentityProvider idp : allIdps) {
			OrganizationConnection row = idpConnectionsById.get(idp.id());
			if (row != null) {
				configuredIdps.add(new OrganizationIdpConnectionView(
						row.id(),
						idp,
						idp.enabled(),
						row.enabled(),
						idp.enabled() && row.enabled()
				));
			}
			else {
				availableIdps.add(idp);
			}
		}

		return new OrganizationConnectionsView(
				org,
				passwordConnectionId,
				passwordConfigured,
				passwordEnabled,
				passwordConfigured && passwordEnabled,
				passkeyConnectionId,
				passkeyConfigured,
				realm.passkeysEnabled(),
				passkeyEnabled,
				passkeyConfigured && passkeyEnabled && realm.passkeysEnabled(),
				configuredIdps,
				availableIdps
		);
	}

	@Override
	public EffectiveClientConnections intersectOrganizationConnections(
			Realm realm,
			UUID orgId,
			EffectiveClientConnections baseConnections
	) {
		if (baseConnections == null) {
			return new EffectiveClientConnections(null, null, false, false, List.of());
		}
		if (realm == null || orgId == null) {
			return failClosedConnections(baseConnections);
		}
		if (this.organizationRepository.findByRealmIdAndId(realm.id(), orgId).isEmpty()) {
			return failClosedConnections(baseConnections);
		}

		List<OrganizationConnection> enabledConnections = findEnabledConnections(realm.id(), orgId);
		if (enabledConnections.isEmpty()) {
			return failClosedConnections(baseConnections);
		}

		boolean orgPasswordEnabled = false;
		boolean orgPasskeyEnabled = false;
		Set<UUID> orgEnabledIdpIds = new HashSet<>();
		for (OrganizationConnection connection : enabledConnections) {
			switch (connection.connectionType()) {
				case PASSWORD -> orgPasswordEnabled = true;
				case PASSKEY -> orgPasskeyEnabled = true;
				case IDP -> {
					if (connection.idpId() != null) {
						orgEnabledIdpIds.add(connection.idpId());
					}
				}
			}
		}

		boolean passwordAllowed = baseConnections.passwordAllowed() && orgPasswordEnabled;
		boolean passkeyAllowed = baseConnections.passkeyAllowed() && realm.passkeysEnabled() && orgPasskeyEnabled;
		List<ClientIdentityProviderSummary> allowedIdps = baseConnections.allowedIdentityProviders().stream()
				.filter(idp -> idp.enabled() && orgEnabledIdpIds.contains(idp.id()))
				.toList();

		return new EffectiveClientConnections(
				baseConnections.registeredClientId(),
				baseConnections.clientId(),
				passwordAllowed,
				passkeyAllowed,
				allowedIdps
		);
	}

	@Override
	public boolean isConnectionEnabledForOrganization(UUID realmId, UUID orgId, String connectionKey) {
		if (realmId == null || orgId == null || connectionKey == null || connectionKey.isBlank()) {
			return false;
		}
		String trimmed = connectionKey.trim();
		if (OrganizationConnection.KEY_PASSWORD.equalsIgnoreCase(trimmed)) {
			return this.queryRepository.isConnectionEnabled(realmId, orgId, ClientConnectionType.PASSWORD, null);
		}
		if (OrganizationConnection.KEY_PASSKEY.equalsIgnoreCase(trimmed)) {
			return this.queryRepository.isConnectionEnabled(realmId, orgId, ClientConnectionType.PASSKEY, null);
		}
		if (trimmed.length() > OrganizationConnection.KEY_IDP_PREFIX.length()
				&& trimmed.regionMatches(true, 0, OrganizationConnection.KEY_IDP_PREFIX, 0, OrganizationConnection.KEY_IDP_PREFIX.length())) {
			UUID idpId = tryParseUuid(trimmed.substring(OrganizationConnection.KEY_IDP_PREFIX.length()));
			if (idpId == null) {
				return false;
			}
			return this.queryRepository.isConnectionEnabled(realmId, orgId, ClientConnectionType.IDP, idpId);
		}
		return false;
	}

	// --- Applications ---

	@Transactional
	public Organization updateApplicationPolicy(
			UUID realmId,
			UUID orgId,
			ThirdPartyAccessPolicy thirdPartyAccessPolicy,
			boolean perAppAccessEnabled
	) {
		Organization org = getById(realmId, orgId);
		ThirdPartyAccessPolicy resolvedPolicy = thirdPartyAccessPolicy != null
				? thirdPartyAccessPolicy
				: ThirdPartyAccessPolicy.BLOCK;
		return this.organizationRepository.save(
				org.withApplicationPolicy(resolvedPolicy, perAppAccessEnabled, now()));
	}

	@Transactional
	public OrganizationApplicationsView addApplication(UUID realmId, UUID orgId, UUID registeredClientId) {
		Organization org = getById(realmId, orgId);
		requireId(registeredClientId, "Client ID");
		OAuth2Client client = this.clientService.getById(realmId, registeredClientId);
		if (!client.enabled()) {
			throw new OrganizationValidationException(
					"Only enabled clients can be assigned to an organization");
		}
		this.queryRepository.addApplication(realmId, org.id(), client.id(), now());
		return getApplicationsView(realmId, org.id());
	}

	@Transactional
	public boolean removeApplication(UUID realmId, UUID orgId, UUID registeredClientId) {
		Organization org = getById(realmId, orgId);
		requireId(registeredClientId, "Client ID");
		return this.queryRepository.removeApplication(realmId, org.id(), registeredClientId);
	}

	public OrganizationApplicationsView getApplicationsView(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		Set<UUID> assignedIds = this.queryRepository.findLinkedApplicationIds(realmId, org.id());
		List<OAuth2Client> allClients = this.clientService.findAllByRealm(realmId);

		List<OrganizationApplicationItem> assigned = new ArrayList<>();
		List<OAuth2Client> available = new ArrayList<>();
		for (OAuth2Client client : allClients) {
			if (assignedIds.contains(client.id())) {
				assigned.add(new OrganizationApplicationItem(
						client,
						evaluateApplicationAllowed(org, client, true)
				));
			}
			else if (client.enabled()) {
				available.add(client);
			}
		}
		return new OrganizationApplicationsView(
				org,
				org.thirdPartyAccessPolicy(),
				org.perAppAccessEnabled(),
				assigned,
				available
		);
	}

	@Override
	public boolean isApplicationAllowed(UUID realmId, UUID orgId, OAuth2Client client) {
		if (realmId == null || orgId == null || client == null) {
			return false;
		}
		if (!client.enabled() || !realmId.equals(client.realmId())) {
			return false;
		}
		Optional<Organization> orgOpt = this.organizationRepository.findByRealmIdAndId(realmId, orgId);
		if (orgOpt.isEmpty()) {
			return false;
		}
		Organization org = orgOpt.get();
		if (!client.firstParty() && org.thirdPartyAccessPolicy() == ThirdPartyAccessPolicy.BLOCK) {
			return false;
		}
		if (org.perAppAccessEnabled()) {
			return this.queryRepository.isApplicationLinked(realmId, org.id(), client.id());
		}
		return true;
	}

	// --- M2M Access ---

	@Transactional
	public OAuth2Client grantM2mAccess(UUID realmId, UUID orgId, UUID registeredClientId) {
		Organization org = getById(realmId, orgId);
		requireId(registeredClientId, "Client ID");
		OAuth2Client client = this.clientService.getById(realmId, registeredClientId);
		if (!client.supportsClientCredentials()) {
			throw new OrganizationValidationException(
					"Client must support client_credentials grant to access an organization via M2M");
		}
		this.queryRepository.grantM2mAccess(realmId, org.id(), client.id(), now());
		return client;
	}

	@Transactional
	public boolean revokeM2mAccess(UUID realmId, UUID orgId, UUID registeredClientId) {
		Organization org = getById(realmId, orgId);
		requireId(registeredClientId, "Client ID");
		return this.queryRepository.revokeM2mAccess(realmId, org.id(), registeredClientId);
	}

	public OrganizationM2mView findM2mClientsView(UUID realmId, UUID orgId) {
		Organization org = getById(realmId, orgId);
		Set<UUID> explicitGrants = this.queryRepository.findGrantedM2mClientIds(realmId, org.id());
		List<OAuth2Client> m2mClients = this.clientService.findM2mClientsByRealm(realmId);
		List<OrganizationM2mClientItem> items = new ArrayList<>(m2mClients.size());
		for (OAuth2Client client : m2mClients) {
			boolean explicit = explicitGrants.contains(client.id());
			boolean anyOrg = client.allowAnyOrgM2m();
			boolean authorized = client.enabled() && (explicit || anyOrg);
			items.add(new OrganizationM2mClientItem(client, explicit, anyOrg, authorized));
		}
		return new OrganizationM2mView(org, items);
	}

	public List<OAuth2Client> findM2mClientsByRealm(UUID realmId) {
		requireId(realmId, "Realm ID");
		return this.clientService.findM2mClientsByRealm(realmId);
	}

	@Transactional
	public OAuth2Client updateAnyOrgM2m(UUID realmId, UUID registeredClientId, boolean allowAnyOrgM2m) {
		requireId(realmId, "Realm ID");
		requireId(registeredClientId, "Client ID");
		return this.clientService.updateAnyOrgM2m(realmId, registeredClientId, allowAnyOrgM2m);
	}

	@Override
	public boolean isM2mClientAuthorized(UUID realmId, UUID orgId, OAuth2Client client) {
		if (realmId == null || orgId == null || client == null) {
			return false;
		}
		if (!client.enabled() || !realmId.equals(client.realmId()) || !client.supportsClientCredentials()) {
			return false;
		}
		Optional<Organization> orgOpt = this.organizationRepository.findByRealmIdAndId(realmId, orgId);
		if (orgOpt.isEmpty()) {
			return false;
		}
		return client.allowAnyOrgM2m()
				|| this.queryRepository.hasExplicitM2mAccess(realmId, orgId, client.id());
	}

	// --- Internal helpers ---

	private void lockOrganizationOrThrow(UUID realmId, UUID orgId) {
		if (!this.queryRepository.lockOrganizationRow(realmId, orgId)) {
			throw new OrganizationNotFoundException("Organization not found: " + orgId);
		}
	}

	private static EffectiveClientConnections failClosedConnections(EffectiveClientConnections baseConnections) {
		return new EffectiveClientConnections(
				baseConnections.registeredClientId(),
				baseConnections.clientId(),
				false,
				false,
				List.of()
		);
	}

	private static boolean evaluateApplicationAllowed(Organization org, OAuth2Client client, boolean linked) {
		if (!client.enabled()) {
			return false;
		}
		if (!client.firstParty() && org.thirdPartyAccessPolicy() == ThirdPartyAccessPolicy.BLOCK) {
			return false;
		}
		return !org.perAppAccessEnabled() || linked;
	}

	private static OrganizationMemberView toMemberView(
			OrganizationMemberRow row,
			List<OrganizationRole> directRoles,
			List<OrganizationRole> inheritedRoles
	) {
		TreeSet<String> effectiveNames = new TreeSet<>();
		for (OrganizationRole role : directRoles) {
			effectiveNames.add(role.name());
		}
		for (OrganizationRole role : inheritedRoles) {
			effectiveNames.add(role.name());
		}
		return new OrganizationMemberView(
				row.user(),
				row.joinedAt(),
				directRoles,
				inheritedRoles,
				List.copyOf(effectiveNames)
		);
	}

	private String generatePublicId() {
		StringBuilder sb = new StringBuilder(PUBLIC_ID_PREFIX.length() + PUBLIC_ID_RANDOM_LENGTH);
		sb.append(PUBLIC_ID_PREFIX);
		for (int i = 0; i < PUBLIC_ID_RANDOM_LENGTH; i++) {
			sb.append(BASE62_ALPHABET[this.secureRandom.nextInt(BASE62_ALPHABET.length)]);
		}
		return sb.toString();
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static UUID tryParseUuid(String raw) {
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

	private static void requireId(UUID id, String fieldName) {
		if (id == null) {
			throw new IllegalArgumentException(fieldName + " must not be null");
		}
	}

	private static String normalizeSearchQuery(String searchQuery) {
		if (searchQuery == null || searchQuery.isBlank()) {
			return null;
		}
		return searchQuery.trim();
	}

	public static String normalizeName(String rawName) {
		if (rawName == null || rawName.isBlank()) {
			throw new OrganizationValidationException("Organization name must not be blank");
		}
		String normalized = rawName.trim().toLowerCase(Locale.ROOT);
		if (normalized.length() > Organization.MAX_NAME_LENGTH || !NAME_PATTERN.matcher(normalized).matches()) {
			throw new OrganizationValidationException(
					"Organization name must be 1 to 64 characters, start with a lowercase letter or digit, and contain only lowercase letters, digits, underscores, or hyphens");
		}
		return normalized;
	}

	public static String normalizeDisplayName(String rawDisplayName) {
		if (rawDisplayName == null || rawDisplayName.isBlank()) {
			throw new OrganizationValidationException("Organization display name must not be blank");
		}
		String trimmed = rawDisplayName.trim();
		if (containsControlChars(trimmed)) {
			throw new OrganizationValidationException("Organization display name must not contain control characters");
		}
		if (trimmed.length() > Organization.MAX_DISPLAY_NAME_LENGTH) {
			throw new OrganizationValidationException(
					"Organization display name must not exceed " + Organization.MAX_DISPLAY_NAME_LENGTH + " characters");
		}
		return trimmed;
	}

	private static String normalizeMetadataKey(String rawKey) {
		if (rawKey == null || rawKey.isBlank()) {
			throw new OrganizationValidationException("Metadata key must not be blank");
		}
		String trimmed = rawKey.trim();
		if (containsControlChars(trimmed)) {
			throw new OrganizationValidationException("Metadata key must not contain control characters");
		}
		if (trimmed.length() > Organization.MAX_METADATA_KEY_LENGTH) {
			throw new OrganizationValidationException(
					"Metadata key must not exceed " + Organization.MAX_METADATA_KEY_LENGTH + " characters");
		}
		return trimmed;
	}

	private static String normalizeMetadataValue(String rawValue) {
		if (rawValue == null) {
			return "";
		}
		String trimmed = rawValue.trim();
		if (containsControlChars(trimmed)) {
			throw new OrganizationValidationException("Metadata value must not contain control characters");
		}
		if (trimmed.length() > Organization.MAX_METADATA_VALUE_LENGTH) {
			throw new OrganizationValidationException(
					"Metadata value must not exceed " + Organization.MAX_METADATA_VALUE_LENGTH + " characters");
		}
		return trimmed;
	}

	private static String normalizeRoleName(String rawName) {
		if (rawName == null || rawName.isBlank()) {
			throw new OrganizationValidationException("Organization role name must not be blank");
		}
		String trimmed = rawName.trim();
		if (containsControlChars(trimmed)) {
			throw new OrganizationValidationException("Organization role name must not contain control characters");
		}
		if (trimmed.length() > OrganizationRole.MAX_NAME_LENGTH) {
			throw new OrganizationValidationException(
					"Organization role name must not exceed " + OrganizationRole.MAX_NAME_LENGTH + " characters");
		}
		return trimmed;
	}

	private static String normalizeRoleDescription(String rawDescription) {
		if (rawDescription == null || rawDescription.isBlank()) {
			return null;
		}
		String trimmed = rawDescription.trim();
		if (containsControlChars(trimmed)) {
			throw new OrganizationValidationException("Organization role description must not contain control characters");
		}
		if (trimmed.length() > OrganizationRole.MAX_DESCRIPTION_LENGTH) {
			throw new OrganizationValidationException(
					"Organization role description must not exceed " + OrganizationRole.MAX_DESCRIPTION_LENGTH + " characters");
		}
		return trimmed;
	}

	private static boolean containsControlChars(String value) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch < 0x20 || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

}
