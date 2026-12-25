package com.yigitucun.warden.oauth2.web;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
public class OAuth2CallbackConfirmationController {

	private static final Duration APPROVAL_TTL = Duration.ofMinutes(2);

	@GetMapping("/realms/{realm}/oauth2/callback-confirmation")
	public String confirmPage(
			@RequestParam(name = "token", defaultValue = "") String token,
			Authentication authentication,
			HttpServletRequest request,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		HttpSession session = request.getSession(false);
		PendingCallbackConfirmation pending = findPending(session, realm, token);
		if (pending == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired callback confirmation token");
		}

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("principalName", principal.getUsername());
		model.addAttribute("pending", pending);
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		return "pages/callback_confirmation";
	}

	@PostMapping("/realms/{realm}/oauth2/callback-confirmation")
	@SuppressWarnings("unchecked")
	public String submitDecision(
			@RequestParam(name = "token", defaultValue = "") String token,
			@RequestParam(name = "decision", defaultValue = "deny") String decision,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = RealmContext.current();
		requirePrincipalInRealm(authentication, realm);
		HttpSession session = request.getSession(false);
		PendingCallbackConfirmation pending = consumePending(session, realm, token);
		if (pending == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired callback confirmation token");
		}

		if (!"approve".equalsIgnoreCase(decision)) {
			return "redirect:" + NonVerifiableCallbackConfirmationFilter.buildErrorRedirect(
					pending.redirectUri(),
					"access_denied",
					pending.state()
			);
		}

		Instant now = Instant.now();
		Object raw = session.getAttribute(NonVerifiableCallbackConfirmationFilter.APPROVED_CONFIRMATIONS_ATTR);
		Map<String, ApprovedCallbackConfirmation> approvals = raw instanceof Map<?, ?> existing
				? new LinkedHashMap<>((Map<String, ApprovedCallbackConfirmation>) existing)
				: new LinkedHashMap<>();
		approvals.values().removeIf(entry -> entry == null || !now.isBefore(entry.expiresAt()));
		approvals.put(pending.token(), new ApprovedCallbackConfirmation(
				pending.realmId(),
				pending.clientId(),
				pending.redirectUri(),
				pending.originalQueryString(),
				now.plus(APPROVAL_TTL)
		));
		session.setAttribute(NonVerifiableCallbackConfirmationFilter.APPROVED_CONFIRMATIONS_ATTR, approvals);

		String resumePath = "/realms/" + realm.name() + "/oauth2/authorize";
		if (StringUtils.hasText(pending.originalQueryString())) {
			resumePath += "?" + pending.originalQueryString();
		}
		return "redirect:" + resumePath;
	}

	@SuppressWarnings("unchecked")
	private static PendingCallbackConfirmation findPending(HttpSession session, Realm realm, String token) {
		if (session == null || !StringUtils.hasText(token)) {
			return null;
		}
		Object raw = session.getAttribute(NonVerifiableCallbackConfirmationFilter.PENDING_CONFIRMATIONS_ATTR);
		if (!(raw instanceof Map<?, ?> map)) {
			return null;
		}
		PendingCallbackConfirmation pending = ((Map<String, PendingCallbackConfirmation>) map).get(token.trim());
		if (pending == null || pending.isExpired(Instant.now()) || !realm.id().equals(pending.realmId())) {
			return null;
		}
		return pending;
	}

	@SuppressWarnings("unchecked")
	private static PendingCallbackConfirmation consumePending(HttpSession session, Realm realm, String token) {
		if (session == null || !StringUtils.hasText(token)) {
			return null;
		}
		Object raw = session.getAttribute(NonVerifiableCallbackConfirmationFilter.PENDING_CONFIRMATIONS_ATTR);
		if (!(raw instanceof Map<?, ?> mapObj)) {
			return null;
		}
		Map<String, PendingCallbackConfirmation> map = new LinkedHashMap<>((Map<String, PendingCallbackConfirmation>) mapObj);
		PendingCallbackConfirmation pending = map.remove(token.trim());
		session.setAttribute(NonVerifiableCallbackConfirmationFilter.PENDING_CONFIRMATIONS_ATTR, map);
		if (pending == null || pending.isExpired(Instant.now()) || !realm.id().equals(pending.realmId())) {
			return null;
		}
		return pending;
	}

	private static WardenUserDetails requirePrincipalInRealm(Authentication authentication, Realm realm) {
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authentication required");
		}
		if (!realm.id().equals(userDetails.getRealmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm callback confirmation denied");
		}
		return userDetails;
	}

}
