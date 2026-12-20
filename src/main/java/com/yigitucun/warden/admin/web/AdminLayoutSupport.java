package com.yigitucun.warden.admin.web;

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
		List<Realm> realms = this.realmService.findAll();
		Realm userRealm = resolveUserRealm(authentication, realms);
		Realm activeRealm = resolveActiveRealm(requestedRealmName, userRealm, realms);

		return new AdminLayoutModel(
				activeNav,
				activeRealm,
				realms,
				authentication.getName(),
				userRealm.name(),
				csrfToken.getHeaderName(),
				csrfToken.getParameterName(),
				csrfToken.getToken()
		);
	}

	private Realm resolveUserRealm(Authentication authentication, List<Realm> realms) {
		if (authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return realms.stream()
					.filter(realm -> realm.id().equals(userDetails.getRealmId()))
					.findFirst()
					.orElseGet(() -> defaultRealm(realms));
		}
		return defaultRealm(realms);
	}

	private Realm resolveActiveRealm(String requestedRealmName, Realm fallbackRealm, List<Realm> realms) {
		if (requestedRealmName != null && !requestedRealmName.isBlank()) {
			String trimmed = requestedRealmName.trim();
			Realm activeRealm = realms.stream()
					.filter(realm -> realm.name().equals(trimmed))
					.findFirst()
					.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + trimmed));
			storeActiveRealmInSession(activeRealm.name());
			return activeRealm;
		}
		HttpSession session = currentSession(false);
		if (session != null && session.getAttribute(ACTIVE_REALM_SESSION_ATTRIBUTE) instanceof String storedRealm
				&& !storedRealm.isBlank()) {
			Realm matched = realms.stream()
					.filter(realm -> realm.name().equals(storedRealm))
					.findFirst()
					.orElse(null);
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

	private Realm defaultRealm(List<Realm> realms) {
		return realms.stream()
				.filter(Realm::isMaster)
				.findFirst()
				.orElseGet(() -> realms.stream()
						.findFirst()
						.orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "No realms configured")));
	}

}
