package com.yigitucun.warden.attackprotection.filter;

import java.io.IOException;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Verifies Cloudflare Turnstile on {@code POST /realms/{realm}/login} after CSRF validation
 * and before Spring Security runs {@code UsernamePasswordAuthenticationFilter} (Argon2).
 */
public class TurnstileLoginFilter extends OncePerRequestFilter {

	private static final String REALMS_PREFIX = "/realms/";
	private static final String LOGIN_SUFFIX = "/login";

	private final TurnstileService turnstileService;
	private final OAuth2ClientService oauth2ClientService;

	public TurnstileLoginFilter(TurnstileService turnstileService) {
		this(turnstileService, null);
	}

	public TurnstileLoginFilter(TurnstileService turnstileService, OAuth2ClientService oauth2ClientService) {
		this.turnstileService = turnstileService;
		this.oauth2ClientService = oauth2ClientService;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		if (!"POST".equalsIgnoreCase(request.getMethod())) {
			return true;
		}
		String uri = request.getRequestURI();
		String contextPath = request.getContextPath();
		String path = (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
				? uri.substring(contextPath.length())
				: uri;
		return !path.startsWith(REALMS_PREFIX) || !path.endsWith(LOGIN_SUFFIX);
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		Optional<Realm> realmOpt = RealmContext.currentOptional();
		if (realmOpt.isEmpty()) {
			filterChain.doFilter(request, response);
			return;
		}
		Realm realm = realmOpt.get();
		String token = this.turnstileService.extractToken(request, realm.id());
		String username = request.getParameter("username");
		TurnstileService.TurnstileVerificationResult result = this.turnstileService.verifyIfRequired(
				realm.id(),
				TurnstileFlow.LOGIN,
				token,
				ClientIpResolver.resolve(request),
				username,
				ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService)
		);
		if (!result.allowed()) {
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error=bot_check");
			return;
		}
		filterChain.doFilter(request, response);
	}

}
