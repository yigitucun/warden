package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpSession;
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

	@Autowired
	AdminLayoutSupport(RealmService realmService, UserService userService) {
		this.realmService = realmService;
		this.userService = userService;
	}

	AdminLayoutSupport(RealmService realmService) {
		this(realmService, null);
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
		Realm activeRealm = resolveActiveRealm(requestedRealmName, userRealm);
		List<Realm> fetched = this.realmService.search(null, REALM_SWITCHER_LIMIT + 1);
		boolean hasMoreRealms = fetched.size() > REALM_SWITCHER_LIMIT;
		List<Realm> switcherRealms = buildSwitcherRealms(fetched, activeRealm);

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
		boolean canManageRealms = userRealm.isMaster() && authentication.getAuthorities().stream()
				.anyMatch(authority -> ADMIN_AUTHORITY.equals(authority.getAuthority()));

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
				csrfToken.getHeaderName(),
				csrfToken.getParameterName(),
				csrfToken.getToken(),
				breadcrumbs
		);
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
		return resolveActiveRealm(null, userRealm).name();
	}

	private List<Realm> buildSwitcherRealms(List<Realm> fetched, Realm activeRealm) {
		List<Realm> limited = new ArrayList<>(Math.min(fetched.size(), REALM_SWITCHER_LIMIT));
		boolean containsActive = false;
		for (Realm realm : fetched) {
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
			limited.add(0, activeRealm);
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

	private Realm resolveActiveRealm(String requestedRealmName, Realm fallbackRealm) {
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
			Realm matched = this.realmService.findByName(storedRealm).orElse(null);
			if (matched != null) {
				return matched;
			}
			session.removeAttribute(ACTIVE_REALM_SESSION_ATTRIBUTE);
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
						.orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "No realms configured")));
	}

}
