package com.yigitucun.warden.security.application;

import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.MfaPolicyEvaluationPort;
import com.yigitucun.warden.passkey.application.PasskeyMfaPolicyPort;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.RealmSearchSummary;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

/**
 * Centralized authorization gate for the Admin Console ({@code /admin/**}), enforcing
 * Super Admin vs Delegated Realm Admin ({@code REALM_ADMIN} / {@code REALM_VIEWER}) boundaries,
 * immediate revocation, read-only enforcement, secret-export blocking, and conditional MFA policy.
 *
 * <p>Both Super Admin ({@code master} realm {@code ADMIN} role membership, direct or via group)
 * and delegated grants are verified live against PostgreSQL (with short-lived Caffeine caching
 * invalidated across nodes via {@link CacheInvalidationService}) so role revocations take effect
 * immediately even for active HTTP sessions.
 */
@Service
public class AdminAccessService implements PasskeyMfaPolicyPort, MfaPolicyEvaluationPort {

	private static final String ADMIN_AUTHORITY = "ROLE_" + Role.ADMIN_ROLE_NAME;
	private static final String ADMIN_REALMS_PREFIX = "/admin/realms/";
	private static final long SUPER_ADMIN_CACHE_MAX_SIZE = 5_000;
	private static final Duration SUPER_ADMIN_CACHE_TTL = Duration.ofSeconds(30);

	private final RealmService realmService;
	private final DelegatedRealmAdminService delegatedRealmAdminService;
	private final @Nullable GroupService groupService;
	private final CacheInvalidationService cacheInvalidationService;
	private final AtomicLong superAdminCacheVersion = new AtomicLong();
	private final Cache<UUID, Boolean> superAdminCache = Caffeine.newBuilder()
			.maximumSize(SUPER_ADMIN_CACHE_MAX_SIZE)
			.expireAfterWrite(SUPER_ADMIN_CACHE_TTL)
			.build();

	@Autowired
	public AdminAccessService(
			RealmService realmService,
			DelegatedRealmAdminService delegatedRealmAdminService,
			GroupService groupService,
			CacheInvalidationService cacheInvalidationService
	) {
		this.realmService = realmService;
		this.delegatedRealmAdminService = delegatedRealmAdminService;
		this.groupService = groupService;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.cacheInvalidationService.register(
				CacheInvalidationService.CACHE_SUPER_ADMIN,
				this::handleSuperAdminCacheInvalidation
		);
	}

	public AdminAccessService(
			RealmService realmService,
			DelegatedRealmAdminService delegatedRealmAdminService
	) {
		this(realmService, delegatedRealmAdminService, null, CacheInvalidationService.noop());
	}

	public boolean isMasterRealmUser(@Nullable Authentication authentication) {
		return resolveMasterRealmForPrincipal(authentication).isPresent();
	}

	public boolean isSuperAdmin(@Nullable Authentication authentication) {
		Optional<Realm> masterOpt = resolveMasterRealmForPrincipal(authentication);
		if (masterOpt.isEmpty()) {
			return false;
		}
		if (this.groupService == null) {
			return authentication.getAuthorities().stream()
					.anyMatch(authority -> ADMIN_AUTHORITY.equals(authority.getAuthority()));
		}
		WardenUserDetails userDetails = (WardenUserDetails) authentication.getPrincipal();
		UUID masterRealmId = masterOpt.get().id();
		UUID userId = userDetails.getUserId();
		if (CacheInvalidationService.isInWriteTransaction()) {
			return hasLiveMasterAdminRole(masterRealmId, userId);
		}
		Boolean cached = this.superAdminCache.getIfPresent(userId);
		if (cached != null) {
			return cached;
		}
		long version = this.superAdminCacheVersion.get();
		boolean live = hasLiveMasterAdminRole(masterRealmId, userId);
		if (this.superAdminCacheVersion.get() == version) {
			this.superAdminCache.put(userId, live);
		}
		return live;
	}

	public void evictSuperAdminCacheForUser(@Nullable UUID userId) {
		this.superAdminCacheVersion.incrementAndGet();
		if (userId == null) {
			this.superAdminCache.invalidateAll();
		}
		else {
			this.superAdminCache.invalidate(userId);
		}
	}

	public void clearSuperAdminCache() {
		this.superAdminCacheVersion.incrementAndGet();
		this.superAdminCache.invalidateAll();
	}

	private Optional<Realm> resolveMasterRealmForPrincipal(@Nullable Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return Optional.empty();
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return Optional.empty();
		}
		return this.realmService.findByName(Realm.MASTER_NAME)
				.filter(master -> master.id().equals(userDetails.getRealmId()));
	}

	private boolean hasLiveMasterAdminRole(UUID masterRealmId, UUID userId) {
		return this.groupService.findEffectiveRoleNamesByUser(masterRealmId, userId).stream()
				.anyMatch(Role.ADMIN_ROLE_NAME::equals);
	}

	private void handleSuperAdminCacheInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearSuperAdminCache();
			return;
		}
		try {
			UUID userId = UUID.fromString(key);
			evictSuperAdminCacheForUser(userId);
		}
		catch (IllegalArgumentException ignored) {
			clearSuperAdminCache();
		}
	}

	public boolean hasAdminConsoleAccess(@Nullable Authentication authentication) {
		if (isSuperAdmin(authentication)) {
			return true;
		}
		if (!isMasterRealmUser(authentication)) {
			return false;
		}
		WardenUserDetails userDetails = (WardenUserDetails) authentication.getPrincipal();
		return this.delegatedRealmAdminService.hasAnyGrant(userDetails.getUserId());
	}

	public Optional<DelegatedAdminAccessLevel> getAccessLevel(
			@Nullable Authentication authentication,
			@Nullable String realmSlug
	) {
		if (realmSlug == null || realmSlug.isBlank()) {
			return Optional.empty();
		}
		if (isSuperAdmin(authentication)) {
			return Optional.of(DelegatedAdminAccessLevel.REALM_ADMIN);
		}
		if (!isMasterRealmUser(authentication)) {
			return Optional.empty();
		}
		if (Realm.MASTER_NAME.equals(realmSlug)) {
			return Optional.empty();
		}
		WardenUserDetails userDetails = (WardenUserDetails) authentication.getPrincipal();
		return this.delegatedRealmAdminService.findAccessLevel(userDetails.getUserId(), realmSlug);
	}

	public boolean canAccessRealm(@Nullable Authentication authentication, @Nullable String realmSlug) {
		return getAccessLevel(authentication, realmSlug).isPresent();
	}

	public boolean canMutateRealm(@Nullable Authentication authentication, @Nullable String realmSlug) {
		return getAccessLevel(authentication, realmSlug)
				.map(DelegatedAdminAccessLevel::isWriteAllowed)
				.orElse(false);
	}

	public boolean canViewPrivateMetadata(@Nullable Authentication authentication, @Nullable String realmSlug) {
		return canMutateRealm(authentication, realmSlug);
	}

	public boolean isMfaRequiredForUser(Realm realm, @Nullable UUID userId, @Nullable Collection<String> roleNames) {
		if (realm.isMfaRequiredForRoles(roleNames)) {
			return true;
		}
		return realm.isMaster()
				&& realm.mfaPolicy() == MfaPolicy.ADMINS_ONLY
				&& userId != null
				&& this.delegatedRealmAdminService.hasAnyGrant(userId);
	}

	/**
	 * Evaluates whether MFA is mandatory for {@code userId} in {@code realm} by resolving
	 * the user's effective roles (direct + group-inherited) and master delegated admin grants
	 * when {@link MfaPolicy#ADMINS_ONLY} is active.
	 */
	@Override
	public boolean isMfaRequiredForUser(Realm realm, @Nullable UUID userId) {
		if (realm.isMfaAlwaysRequired()) {
			return true;
		}
		if (realm.mfaPolicy() != MfaPolicy.ADMINS_ONLY || userId == null) {
			return false;
		}
		List<String> effectiveRoles = this.groupService != null
				? this.groupService.findEffectiveRoleNamesByUser(realm.id(), userId)
				: List.of();
		return isMfaRequiredForUser(realm, userId, effectiveRoles);
	}

	public Optional<String> findFirstAssignedRealmSlug(@Nullable Authentication authentication) {
		if (!isMasterRealmUser(authentication)) {
			return Optional.empty();
		}
		WardenUserDetails userDetails = (WardenUserDetails) authentication.getPrincipal();
		return this.delegatedRealmAdminService.searchAssignedRealms(userDetails.getUserId(), null, 1).stream()
				.map(Realm::name)
				.findFirst();
	}

	public List<Realm> listAccessibleRealms(@Nullable Authentication authentication) {
		if (isSuperAdmin(authentication)) {
			return this.realmService.findAll();
		}
		if (!isMasterRealmUser(authentication)) {
			return List.of();
		}
		WardenUserDetails userDetails = (WardenUserDetails) authentication.getPrincipal();
		return this.delegatedRealmAdminService.findAssignedRealms(userDetails.getUserId());
	}

	public List<RealmSearchSummary> searchAccessibleRealms(@Nullable Authentication authentication, @Nullable String query, int limit) {
		if (isSuperAdmin(authentication)) {
			return this.realmService.search(query, limit);
		}
		if (!isMasterRealmUser(authentication)) {
			return List.of();
		}
		WardenUserDetails userDetails = (WardenUserDetails) authentication.getPrincipal();
		return this.delegatedRealmAdminService.searchAssignedRealms(userDetails.getUserId(), query, limit).stream()
				.map(RealmSearchSummary::from)
				.toList();
	}

	/**
	 * Authorizes every HTTP request targeting {@code /admin} or {@code /admin/**}.
	 *
	 * <h3>Route Classification</h3>
	 * <ul>
	 *   <li>Super Admins (master realm + {@code ROLE_ADMIN}): full access.</li>
	 *   <li>Non-master users and master users with neither {@code ROLE_ADMIN} nor any active delegated grant: denied ({@code 403}).</li>
	 *   <li>Delegated Admins — global root ({@code GET/HEAD /admin}, {@code GET/HEAD /admin/}):
	 *       allowed without {@code realm} (redirects to first assigned realm) or with an assigned {@code ?realm=<slug>}.</li>
	 *   <li>Delegated Admins — realm listing/switcher ({@code GET/HEAD /admin/realms}, {@code GET/HEAD /admin/realms/search}):
	 *       allowed (controllers filter strictly to assigned realms).</li>
	 *   <li>Delegated Admins — command search ({@code GET/HEAD /admin/command/search?realm=<slug>}):
	 *       allowed only when {@code realm} is an assigned non-master realm.</li>
	 *   <li>Delegated Admins — all other global/shortcut routes ({@code /admin/realms/new}, {@code POST /admin/realms},
	 *       {@code /admin/mfa}, {@code /admin/email-templates}, {@code /admin/attack-protection},
	 *       {@code /admin/security-center}, future global routes): denied ({@code 403}).</li>
	 *   <li>Delegated Admins — {@code /admin/realms/master/**}, {@code /admin/realms/{slug}/delegated-admins/**},
	 *       {@code /admin/realms/{slug}/delete}, {@code /admin/realms/{slug}/status}, {@code DELETE /admin/realms/{slug}}:
	 *       denied ({@code 403}).</li>
	 *   <li>Delegated Admins — {@code REALM_ADMIN} on assigned non-master realm: full read &amp; write access.</li>
	 *   <li>Delegated Admins — {@code REALM_VIEWER} on assigned non-master realm:
	 *       strict {@code GET}/{@code HEAD} read-only; blocks all mutating methods and {@code /export} ({@code 403}).</li>
	 * </ul>
	 */
	public boolean authorizeAdminRequest(@Nullable Authentication authentication, HttpServletRequest request) {
		if (isSuperAdmin(authentication)) {
			return true;
		}
		if (!isMasterRealmUser(authentication)) {
			return false;
		}
		WardenUserDetails userDetails = (WardenUserDetails) authentication.getPrincipal();
		if (!this.delegatedRealmAdminService.hasAnyGrant(userDetails.getUserId())) {
			return false;
		}

		String rawPath = resolveNormalizedPath(request);
		if (hasSuspiciousPathSegments(rawPath)) {
			return false;
		}
		String path;
		try {
			path = java.net.URLDecoder.decode(rawPath, java.nio.charset.StandardCharsets.UTF_8);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		if (hasSuspiciousPathSegments(path)) {
			return false;
		}

		String method = request.getMethod() != null ? request.getMethod().toUpperCase(Locale.ROOT) : "";
		boolean isReadMethod = "GET".equals(method) || "HEAD".equals(method);

		// Root /admin or /admin/
		if ("/admin".equals(path) || "/admin/".equals(path)) {
			if (!isReadMethod) {
				return false;
			}
			String realmParam = request.getParameter("realm");
			if (realmParam == null || realmParam.isBlank()) {
				return true; // AdminController redirects cleanly to first assigned realm
			}
			return this.delegatedRealmAdminService.findAccessLevel(userDetails.getUserId(), realmParam.trim()).isPresent();
		}

		// Realm listing & switcher search (filtered to assigned realms in controller)
		if ("/admin/realms".equals(path) || "/admin/realms/".equals(path) || "/admin/realms/search".equals(path)) {
			return isReadMethod;
		}

		// Command palette search — requires explicit or session-backed assigned realm
		if ("/admin/command/search".equals(path)) {
			if (!isReadMethod) {
				return false;
			}
			String realmParam = request.getParameter("realm");
			if (realmParam != null && !realmParam.isBlank()) {
				return this.delegatedRealmAdminService.findAccessLevel(userDetails.getUserId(), realmParam.trim()).isPresent();
			}
			var session = request.getSession(false);
			if (session != null && session.getAttribute("WARDEN_ADMIN_ACTIVE_REALM") instanceof String stored
					&& !stored.isBlank()) {
				return this.delegatedRealmAdminService.findAccessLevel(userDetails.getUserId(), stored.trim()).isPresent();
			}
			return false;
		}

		// Realm-scoped routes: /admin/realms/{slug} or /admin/realms/{slug}/...
		if (path.startsWith(ADMIN_REALMS_PREFIX)) {
			String remainder = path.substring(ADMIN_REALMS_PREFIX.length());
			int slashIdx = remainder.indexOf('/');
			String slug = slashIdx >= 0 ? remainder.substring(0, slashIdx) : remainder;
			String subPath = slashIdx >= 0 ? remainder.substring(slashIdx) : "";

			if (slug.isBlank() || "new".equals(slug) || "search".equals(slug)) {
				return false;
			}
			if (Realm.MASTER_NAME.equals(slug)) {
				return false;
			}

			// Super Admin-only sub-routes even on an assigned realm
			if (subPath.equals("/delegated-admins") || subPath.startsWith("/delegated-admins/")) {
				return false;
			}
			if (subPath.equals("/delete") || subPath.startsWith("/delete/")) {
				return false;
			}
			if (subPath.equals("/status") || subPath.startsWith("/status/")) {
				return false;
			}
			if (subPath.isEmpty() && "DELETE".equals(method)) {
				return false;
			}

			Optional<DelegatedAdminAccessLevel> levelOpt =
					this.delegatedRealmAdminService.findAccessLevel(userDetails.getUserId(), slug);
			if (levelOpt.isEmpty()) {
				return false;
			}
			DelegatedAdminAccessLevel level = levelOpt.get();

			if (level == DelegatedAdminAccessLevel.REALM_VIEWER) {
				if (!isReadMethod) {
					return false;
				}
				// Secret-exposure guard: block realm config export and SCIM token management for REALM_VIEWER
				if (subPath.equals("/export") || subPath.startsWith("/export/")
						|| subPath.equals("/scim") || subPath.startsWith("/scim/")) {
					return false;
				}
			}

			return true;
		}

		// Deny all other global / shortcut admin routes (e.g. /admin/mfa, /admin/system/**, /admin/attack-protection, etc.)
		return false;
	}

	private static String resolveNormalizedPath(HttpServletRequest request) {
		String contextPath = request.getContextPath() != null ? request.getContextPath() : "";
		String requestUri = request.getRequestURI() != null ? request.getRequestURI() : "";
		String path = (!contextPath.isEmpty() && requestUri.startsWith(contextPath))
				? requestUri.substring(contextPath.length())
				: requestUri;
		if (path.isEmpty()) {
			return "/";
		}
		return path;
	}

	private static boolean hasSuspiciousPathSegments(String path) {
		return path.contains("..") || path.contains("\\") || path.contains(";") || path.contains("//");
	}

}
