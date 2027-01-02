package com.yigitucun.warden.security.infrastructure;

import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.ClientIpResolver;
import com.yigitucun.warden.web.SecurityHeaderConstants;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.header.HeaderWriter;

/**
 * Writes Warden's strict CSP header on every response, extending directives strictly
 * for the active bot detection provider when the current request actually requires
 * a remote challenge (zero external widening when disabled or using self-hosted ALTCHA).
 */
public class WardenCspHeaderWriter implements HeaderWriter {

	public static final String TURNSTILE_CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self' https://challenges.cloudflare.com; "
					+ "style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: https:; "
					+ "connect-src 'self' https://challenges.cloudflare.com; "
					+ "frame-src https://challenges.cloudflare.com; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

	public static final String RECAPTCHA_V2_CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self' https://www.google.com https://www.gstatic.com; "
					+ "style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: https:; "
					+ "connect-src 'self' https://www.google.com; "
					+ "frame-src https://www.google.com https://recaptcha.google.com; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

	public static final String HCAPTCHA_CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self' https://js.hcaptcha.com https://hcaptcha.com https://*.hcaptcha.com; "
					+ "style-src 'self' 'unsafe-inline' https://hcaptcha.com https://*.hcaptcha.com; font-src 'self'; img-src 'self' data: https:; "
					+ "connect-src 'self' https://hcaptcha.com https://*.hcaptcha.com; "
					+ "frame-src https://hcaptcha.com https://*.hcaptcha.com; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

	private static final String REALMS_PREFIX = "/realms/";
	private static final String FORM_ACTION_SELF_DIRECTIVE = "form-action 'self'; ";

	private final AttackProtectionPolicyService policyService;
	private final AttackProtectionSettingsService settingsService;

	public WardenCspHeaderWriter(AttackProtectionPolicyService policyService) {
		this(policyService, null);
	}

	public WardenCspHeaderWriter(
			AttackProtectionPolicyService policyService,
			AttackProtectionSettingsService settingsService
	) {
		this.policyService = policyService;
		this.settingsService = settingsService;
	}

	@Override
	public void writeHeaders(HttpServletRequest request, HttpServletResponse response) {
		if (response.containsHeader("Content-Security-Policy")) {
			return;
		}
		BotDetectionProvider provider = resolveActiveBotProvider(request);
		String csp = switch (provider) {
			case TURNSTILE -> TURNSTILE_CONTENT_SECURITY_POLICY;
			case RECAPTCHA_V2 -> RECAPTCHA_V2_CONTENT_SECURITY_POLICY;
			case HCAPTCHA -> HCAPTCHA_CONTENT_SECURITY_POLICY;
			case ALTCHA -> SecurityHeaderConstants.CONTENT_SECURITY_POLICY;
			case null -> SecurityHeaderConstants.CONTENT_SECURITY_POLICY;
		};
		if (isOAuth2RedirectFlowPath(request)) {
			csp = withoutFormAction(csp);
		}
		response.setHeader("Content-Security-Policy", csp);
	}

	public static String withoutFormAction(String csp) {
		return csp.replace(FORM_ACTION_SELF_DIRECTIVE, "");
	}

	private BotDetectionProvider resolveActiveBotProvider(HttpServletRequest request) {
		Object providerAttr = request.getAttribute(SecurityHeaderConstants.BOT_PROVIDER_ATTRIBUTE);
		if (providerAttr instanceof BotDetectionProvider provider) {
			return provider;
		}
		Object requiredAttr = request.getAttribute(SecurityHeaderConstants.TURNSTILE_REQUIRED_ATTRIBUTE);
		if (requiredAttr instanceof Boolean required) {
			return required ? BotDetectionProvider.TURNSTILE : null;
		}
		if (this.policyService == null) {
			return null;
		}
		TurnstileFlow flow = resolveFlow(request);
		if (flow == null) {
			return null;
		}
		Optional<Realm> realmOpt = RealmContext.currentOptional();
		if (realmOpt.isEmpty()) {
			return null;
		}
		Realm realm = realmOpt.get();
		String clientIp = ClientIpResolver.resolve(request);
		if (!this.policyService.isTurnstileRequired(realm.id(), flow, clientIp, null)) {
			return null;
		}
		if (this.settingsService != null) {
			return this.settingsService.getOrDefaults(realm.id()).botProvider();
		}
		return BotDetectionProvider.TURNSTILE;
	}

	static TurnstileFlow resolveFlow(HttpServletRequest request) {
		String subPath = extractRealmSubPath(request);
		if (subPath == null) {
			return null;
		}
		return switch (subPath) {
			case "/login", "/login/email", "/login/email/resend" -> TurnstileFlow.LOGIN;
			case "/register", "/invitations/accept" -> TurnstileFlow.SIGNUP;
			case "/forgot-password", "/reset-password" -> TurnstileFlow.PASSWORD_RESET;
			default -> null;
		};
	}

	static boolean isOAuth2RedirectFlowPath(HttpServletRequest request) {
		String subPath = extractRealmSubPath(request);
		if (subPath == null) {
			return false;
		}
		if (switch (subPath) {
			case "/login",
					"/login/discover",
					"/login/discover/reset",
					"/login/email",
					"/login/email/verify",
					"/login/magic",
					"/login/mfa",
					"/login/organization",
					"/account",
					"/account/profile",
					"/verify-email/code",
					"/oauth2/authorize",
					"/oauth2/consent",
					"/oauth2/callback-confirmation",
					"/oauth2/device_verification" -> true;
			default -> false;
		}) {
			return true;
		}
		return (subPath.startsWith("/account/identities/") && subPath.endsWith("/link"))
				|| (subPath.startsWith("/broker/") && subPath.endsWith("/login"));
	}

	private static String extractRealmSubPath(HttpServletRequest request) {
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
		return remainder.substring(slashIndex);
	}

}
