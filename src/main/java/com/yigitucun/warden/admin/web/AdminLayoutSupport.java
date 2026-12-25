package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.server.ResponseStatusException;

@Component
class AdminLayoutSupport {

	static final String ACTIVE_REALM_SESSION_ATTRIBUTE = "WARDEN_ADMIN_ACTIVE_REALM";
	static final int REALM_SWITCHER_LIMIT = RealmService.DEFAULT_SEARCH_LIMIT;

	private final RealmService realmService;

	AdminLayoutSupport(RealmService realmService) {
		this.realmService = realmService;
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

		return new AdminLayoutModel(
				activeNav,
				activeRealm,
				switcherRealms,
				hasMoreRealms,
				authentication.getName(),
				userRealm.name(),
				csrfToken.getHeaderName(),
				csrfToken.getParameterName(),
				csrfToken.getToken(),
				breadcrumbs
		);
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
