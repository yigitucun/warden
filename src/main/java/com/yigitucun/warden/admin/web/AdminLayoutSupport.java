package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.RealmSearchSummary;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.application.AdminAccessService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

@Component
class AdminLayoutSupport {

	static final String ACTIVE_REALM_SESSION_ATTRIBUTE = "WARDEN_ADMIN_ACTIVE_REALM";
	static final int REALM_SWITCHER_LIMIT = RealmService.DEFAULT_SEARCH_LIMIT;
	private static final String ADMIN_AUTHORITY = "ROLE_" + Role.ADMIN_ROLE_NAME;

	private final RealmService realmService;
	private final UserService userService;
	private final @Nullable AdminAccessService adminAccessService;

	@Autowired
	AdminLayoutSupport(RealmService realmService, UserService userService, AdminAccessService adminAccessService) {
		this.realmService = realmService;
		this.userService = userService;
		this.adminAccessService = adminAccessService;
	}

	AdminLayoutSupport(RealmService realmService, UserService userService) {
		this(realmService, userService, null);
	}

	AdminLayoutSupport(RealmService realmService) {
		this(realmService, null, null);
	}

	AdminLayoutModel createLayout(
			String activeNav,
			String requestedRealmName,
			Authentication authentication,
			CsrfToken csrfToken
	) {
		return createLayout(activeNav, requestedRealmName, authentication, csrfToken, List.of());
	}

	AdminLayoutModel createLayout(
			String activeNav,
			String requestedRealmName,
			Authentication authentication,
			CsrfToken csrfToken,
			List<AdminBreadcrumbItem> breadcrumbs
	) {
		Realm userRealm = resolveUserRealm(authentication);
		Realm activeRealm = resolveActiveRealm(requestedRealmName, userRealm, authentication);
		List<RealmSearchSummary> fetched = (this.adminAccessService != null)
				? this.adminAccessService.searchAccessibleRealms(authentication, null, REALM_SWITCHER_LIMIT + 1)
				: this.realmService.search(null, REALM_SWITCHER_LIMIT + 1);
		boolean hasMoreRealms = fetched.size() > REALM_SWITCHER_LIMIT;
		List<RealmSearchSummary> switcherRealms = buildSwitcherRealms(fetched, activeRealm);

		String username = authentication.getName();
		String userDisplayName = username;
		String userEmail = "";
		if (this.userService != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			User currentUser = this.userService.findById(userDetails.getRealmId(), userDetails.getUserId()).orElse(null);
			if (currentUser != null) {
				String fullName = (((currentUser.firstName() != null) ? currentUser.firstName() : "")
						+ " " + ((currentUser.lastName() != null) ? currentUser.lastName() : "")).trim();
				if (!fullName.isEmpty()) {
					userDisplayName = fullName;
				}
				if (currentUser.email() != null) {
					userEmail = currentUser.email();
				}
			}
		}

		String realmBaseUrl = resolveRealmBaseUrl(activeRealm.name());
		boolean canManageRealms = (this.adminAccessService != null)
				? this.adminAccessService.isSuperAdmin(authentication)
				: (userRealm.isMaster() && authentication.getAuthorities().stream()
						.anyMatch(authority -> ADMIN_AUTHORITY.equals(authority.getAuthority())));
		boolean readOnly = (this.adminAccessService != null)
				&& !canManageRealms
				&& this.adminAccessService.getAccessLevel(authentication, activeRealm.name())
						.map(level -> level == DelegatedAdminAccessLevel.REALM_VIEWER)
						.orElse(true);

		return new AdminLayoutModel(
				activeNav,
				activeRealm,
				switcherRealms,
				hasMoreRealms,
				username,
				userDisplayName,
				userEmail,
				userRealm.name(),
				realmBaseUrl + "/.well-known/openid-configuration",
				realmBaseUrl + "/oauth2/jwks",
				canManageRealms,
				readOnly,
				csrfToken.getHeaderName(),
				csrfToken.getParameterName(),
				csrfToken.getToken(),
				breadcrumbs
		);
	}

	boolean isSuperAdmin(Authentication authentication) {
		if (this.adminAccessService != null) {
			return this.adminAccessService.isSuperAdmin(authentication);
		}
		return resolveUserRealm(authentication).isMaster()
				&& authentication.getAuthorities().stream()
						.anyMatch(authority -> ADMIN_AUTHORITY.equals(authority.getAuthority()));
	}

	java.util.Optional<String> findFirstAssignedRealmSlug(Authentication authentication) {
		if (this.adminAccessService == null) {
			return java.util.Optional.empty();
		}
		return this.adminAccessService.findFirstAssignedRealmSlug(authentication);
	}

	List<Realm> listAccessibleRealms(Authentication authentication) {
		if (this.adminAccessService != null) {
			return this.adminAccessService.listAccessibleRealms(authentication);
		}
		return this.realmService.findAll();
	}

	List<RealmSearchSummary> searchAccessibleRealms(Authentication authentication, String query, int limit) {
		if (this.adminAccessService != null) {
			return this.adminAccessService.searchAccessibleRealms(authentication, query, limit);
		}
		return this.realmService.search(query, limit);
	}

	private String resolveRealmBaseUrl(String realmName) {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes) {
			return ServletUriComponentsBuilder.fromCurrentContextPath()
					.path("/realms/{realm}")
					.buildAndExpand(realmName)
					.toUriString();
		}
		return "/realms/" + realmName;
	}

	String resolveActiveRealmName(Authentication authentication) {
		Realm userRealm = resolveUserRealm(authentication);
		return resolveActiveRealm(null, userRealm, authentication).name();
	}

	private List<RealmSearchSummary> buildSwitcherRealms(List<RealmSearchSummary> fetched, Realm activeRealm) {
		List<RealmSearchSummary> limited = new ArrayList<>(Math.min(fetched.size(), REALM_SWITCHER_LIMIT));
		boolean containsActive = false;
		for (RealmSearchSummary realm : fetched) {
			if (limited.size() >= REALM_SWITCHER_LIMIT) {
				break;
			}
			limited.add(realm);
			if (realm.id().equals(activeRealm.id())) {
				containsActive = true;
			}
		}
		if (!containsActive) {
			if (limited.size() >= REALM_SWITCHER_LIMIT && !limited.isEmpty()) {
				limited.remove(limited.size() - 1);
			}
			limited.add(0, RealmSearchSummary.from(activeRealm));
		}
		return List.copyOf(limited);
	}

	private Realm resolveUserRealm(Authentication authentication) {
		if (authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return this.realmService.findById(userDetails.getRealmId())
					.orElseGet(this::defaultRealm);
		}
		return defaultRealm();
	}

	private Realm resolveActiveRealm(String requestedRealmName, Realm fallbackRealm, Authentication authentication) {
		if (requestedRealmName != null && !requestedRealmName.isBlank()) {
			String trimmed = requestedRealmName.trim();
			Realm activeRealm = this.realmService.findByName(trimmed)
					.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + trimmed));
			storeActiveRealmInSession(activeRealm.name());
			return activeRealm;
		}
		HttpSession session = currentSession(false);
		if (session != null && session.getAttribute(ACTIVE_REALM_SESSION_ATTRIBUTE) instanceof String storedRealm
				&& !storedRealm.isBlank()) {
			boolean allowed = this.adminAccessService == null
					|| this.adminAccessService.canAccessRealm(authentication, storedRealm);
			Realm matched = allowed ? this.realmService.findByName(storedRealm).orElse(null) : null;
			if (matched != null) {
				return matched;
			}
			session.removeAttribute(ACTIVE_REALM_SESSION_ATTRIBUTE);
		}
		if (this.adminAccessService != null && !this.adminAccessService.isSuperAdmin(authentication)) {
			return this.adminAccessService.findFirstAssignedRealmSlug(authentication)
					.flatMap(this.realmService::findByName)
					.orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN, "No accessible realms assigned"));
		}
		return fallbackRealm;
	}

	private void storeActiveRealmInSession(String realmName) {
		HttpSession session = currentSession(true);
		if (session != null) {
			session.setAttribute(ACTIVE_REALM_SESSION_ATTRIBUTE, realmName);
		}
	}

	private HttpSession currentSession(boolean create) {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			return attributes.getRequest().getSession(create);
		}
		return null;
	}

	private Realm defaultRealm() {
		return this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.search(null, 1).stream()
						.findFirst()
						.flatMap(summary -> this.realmService.findById(summary.id()))
						.orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "No realms configured")));
	}

}
