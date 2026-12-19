package com.yigitucun.warden.security.infrastructure;

import java.io.IOException;

import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

public class UserSessionRevocationFilter extends OncePerRequestFilter {

	private final UserSessionService userSessionService;

	public UserSessionRevocationFilter(UserSessionService userSessionService) {
		this.userSessionService = userSessionService;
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
				&& authentication.getPrincipal() instanceof WardenUserDetails) {
			HttpSession session = request.getSession(false);
			if (session != null) {
				if (this.userSessionService.isRevoked(session.getId())) {
					SecurityContextHolder.clearContext();
					try {
						session.invalidate();
					}
					catch (IllegalStateException ignored) {
						// Session was already invalidated
					}
				}
				else {
					this.userSessionService.touchSession(session.getId());
				}
			}
		}
		filterChain.doFilter(request, response);
	}

}
