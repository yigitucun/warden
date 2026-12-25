package com.yigitucun.warden.security.infrastructure;

import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.web.ClientIpResolver;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.header.HeaderWriter;

/**
 * Writes Warden's strict CSP header on every response, extending {@code script-src},
 * {@code connect-src}, and {@code frame-src} for {@code https://challenges.cloudflare.com}
 * exclusively when the current request actually requires a Cloudflare Turnstile challenge
 * (respecting per-flow policy, {@code AFTER_FAILURES} threshold, and IP allowlist).
 */
public class WardenCspHeaderWriter implements HeaderWriter {

	public static final String TURNSTILE_REQUIRED_ATTRIBUTE = "warden.turnstile.required";

	public static final String TURNSTILE_CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self' https://challenges.cloudflare.com; "
					+ "style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: https:; "
					+ "connect-src 'self' https://challenges.cloudflare.com; "
					+ "frame-src https://challenges.cloudflare.com; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

	private static final String REALMS_PREFIX = "/realms/";

	private final AttackProtectionPolicyService policyService;

	public WardenCspHeaderWriter(AttackProtectionPolicyService policyService) {
		this.policyService = policyService;
	}

	@Override
	public void writeHeaders(HttpServletRequest request, HttpServletResponse response) {
		if (response.containsHeader("Content-Security-Policy")) {
			return;
		}
		if (requiresTurnstileCsp(request)) {
			response.setHeader("Content-Security-Policy", TURNSTILE_CONTENT_SECURITY_POLICY);
		}
		else {
			response.setHeader("Content-Security-Policy", SecurityConfiguration.CONTENT_SECURITY_POLICY);
		}
	}

	private boolean requiresTurnstileCsp(HttpServletRequest request) {
		Object attribute = request.getAttribute(TURNSTILE_REQUIRED_ATTRIBUTE);
		if (attribute instanceof Boolean required) {
			return required;
		}
		if (this.policyService == null) {
			return false;
		}
		TurnstileFlow flow = resolveFlow(request);
		if (flow == null) {
			return false;
		}
		Optional<Realm> realmOpt = RealmContext.currentOptional();
		if (realmOpt.isEmpty()) {
			return false;
		}
		String clientIp = ClientIpResolver.resolve(request);
		return this.policyService.isTurnstileRequired(realmOpt.get().id(), flow, clientIp, null);
	}

	static TurnstileFlow resolveFlow(HttpServletRequest request) {
		String uri = request.getRequestURI();
		if (uri == null || uri.isEmpty()) {
			return null;
		}
		String contextPath = request.getContextPath();
		String path = (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
				? uri.substring(contextPath.length())
				: uri;
		if (!path.startsWith(REALMS_PREFIX)) {
			return null;
		}
		String remainder = path.substring(REALMS_PREFIX.length());
		int slashIndex = remainder.indexOf('/');
		if (slashIndex <= 0) {
			return null;
		}
		String subPath = remainder.substring(slashIndex);
		return switch (subPath) {
			case "/login" -> TurnstileFlow.LOGIN;
			case "/register" -> TurnstileFlow.SIGNUP;
			case "/forgot-password", "/reset-password" -> TurnstileFlow.PASSWORD_RESET;
			default -> null;
		};
	}

}
