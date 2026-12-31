package com.yigitucun.warden.security.infrastructure;

import java.io.IOException;

import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

public class UserSessionRevocationFilter extends OncePerRequestFilter {

	private final UserSessionService userSessionService;
	private final @Nullable RequestMatcher requestMatcher;

	public UserSessionRevocationFilter(UserSessionService userSessionService) {
		this(userSessionService, null);
	}

	public UserSessionRevocationFilter(UserSessionService userSessionService, @Nullable RequestMatcher requestMatcher) {
		this.userSessionService = userSessionService;
		this.requestMatcher = requestMatcher;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		return this.requestMatcher != null && !this.requestMatcher.matches(request);
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (authentication != null
				&& authentication.isAuthenticated()
				&& authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			HttpSession session = request.getSession(false);
			if (session != null && this.userSessionService.checkRevokedAndTouch(
					userDetails.getRealmId(), userDetails.getUserId(), session.getId())) {
				SecurityContextHolder.clearContext();
				try {
					session.invalidate();
				}
				catch (IllegalStateException ignored) {
					// Session was already invalidated
				}
			}
		}
		filterChain.doFilter(request, response);
	}

}
